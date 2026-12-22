// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package oomkiller

import (
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

const (
	mb = 1 << 20
	gb = 1 << 30
)

func TestComputeThresholds(t *testing.T) {
	tests := []struct {
		name          string
		limit         uint64
		pct           int
		wantThreshold uint64
		wantEmergency uint64
		wantMFTrigger uint64
	}{
		{
			name:          "zero limit disables",
			limit:         0,
			pct:           85,
			wantThreshold: 0,
			wantEmergency: 0,
			wantMFTrigger: 0,
		},
		{
			name:          "zero pct disables",
			limit:         1 * gb,
			pct:           0,
			wantThreshold: 0,
			wantEmergency: 0,
			wantMFTrigger: 0,
		},
		{
			name:          "negative pct disables",
			limit:         1 * gb,
			pct:           -5,
			wantThreshold: 0,
			wantEmergency: 0,
			wantMFTrigger: 0,
		},
		{
			name:          "100 pct disables",
			limit:         1 * gb,
			pct:           100,
			wantThreshold: 0,
			wantEmergency: 0,
			wantMFTrigger: 0,
		},
		{
			name:          "1 GiB at 85 pct",
			limit:         1000 * mb,
			pct:           85,
			wantThreshold: 850 * mb,
			wantEmergency: 925 * mb,
			wantMFTrigger: 765 * mb,
		},
		{
			name:          "4 GiB at 90 pct caps trigger margin at 128 MiB",
			limit:         4000 * mb,
			pct:           90,
			wantThreshold: 3600 * mb,
			wantEmergency: 3800 * mb,
			wantMFTrigger: 3600*mb - maxPressureMarginBytes,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotThresh, gotEmerg, gotTrigger := ComputeThresholds(tc.limit, tc.pct)
			if gotThresh != tc.wantThreshold || gotEmerg != tc.wantEmergency || gotTrigger != tc.wantMFTrigger {
				t.Errorf("ComputeThresholds(%d, %d) = (%d, %d, %d), want (%d, %d, %d)",
					tc.limit, tc.pct, gotThresh, gotEmerg, gotTrigger,
					tc.wantThreshold, tc.wantEmergency, tc.wantMFTrigger)
			}
		})
	}

	// Verify MaxUint64 does not overflow.
	thresh, emerg, trigger := ComputeThresholds(math.MaxUint64, 85)
	if thresh == 0 || emerg <= thresh || trigger == 0 || trigger >= thresh {
		t.Errorf("ComputeThresholds(MaxUint64, 85) = (%d, %d, %d), expected ordered non-zero thresholds", thresh, emerg, trigger)
	}
}

func TestSelectVictimProtectsPID1EvenIfLargest(t *testing.T) {
	procs := []ProcessInfo{
		{PID: 1, Comm: "init", RSSBytes: 900 * mb, OOMScoreAdj: 0, IsGlobalInit: true},
		{PID: 42, Comm: "worker", RSSBytes: 20 * mb, OOMScoreAdj: 0},
	}
	victim, score, ok := SelectVictim(procs, 1*gb)
	if !ok {
		t.Fatalf("SelectVictim returned ok=false, want pid 42")
	}
	if victim.PID != 42 {
		t.Errorf("SelectVictim chose pid=%d, want 42 (PID 1 must never be killed)", victim.PID)
	}
	if score <= 0 {
		t.Errorf("SelectVictim score=%d, want > 0", score)
	}
}

func TestSelectVictimProtectsOOMScoreAdjMin(t *testing.T) {
	procs := []ProcessInfo{
		{PID: 1, Comm: "init", RSSBytes: 50 * mb, OOMScoreAdj: 0, IsGlobalInit: true},
		{PID: 10, Comm: "harness", RSSBytes: 600 * mb, OOMScoreAdj: OOMScoreAdjMin},
		{PID: 42, Comm: "child", RSSBytes: 100 * mb, OOMScoreAdj: 0},
	}
	victim, _, ok := SelectVictim(procs, 1*gb)
	if !ok {
		t.Fatalf("SelectVictim returned ok=false, want pid 42")
	}
	if victim.PID != 42 {
		t.Errorf("SelectVictim chose pid=%d, want 42 (oom_score_adj=-1000 must never be killed)", victim.PID)
	}
}

func TestSelectVictimNoEligibleWhenAllProtected(t *testing.T) {
	procs := []ProcessInfo{
		{PID: 1, Comm: "init", RSSBytes: 300 * mb, OOMScoreAdj: 1000, IsGlobalInit: true},
		{PID: 10, Comm: "harness", RSSBytes: 500 * mb, OOMScoreAdj: OOMScoreAdjMin},
		{PID: 11, Comm: "daemon", RSSBytes: 100 * mb, OOMScoreAdj: -1001},
		{PID: 20, Comm: "exiting", RSSBytes: 200 * mb, OOMScoreAdj: 0, Exiting: true},
		{PID: 21, Comm: "empty", RSSBytes: 0, OOMScoreAdj: 0},
		{PID: 22, Comm: "already-killed", RSSBytes: 200 * mb, OOMScoreAdj: 0, RecentlyKilled: true},
	}
	if victim, _, ok := SelectVictim(procs, 1*gb); ok {
		t.Errorf("SelectVictim chose pid=%d (%q), want no eligible victim", victim.PID, victim.Comm)
	}
}

func TestSelectVictimBadnessFormulaAndTieBreakers(t *testing.T) {
	const totalMem = 1000 * mb

	t.Run("oom_score_adj shifts badness score", func(t *testing.T) {
		procs := []ProcessInfo{
			// Score ~ 400MB/pageSize + 0 = 400MB worth of pages.
			{PID: 10, Comm: "big-neutral", RSSBytes: 400 * mb, OOMScoreAdj: 0},
			// Score ~ 200MB/pageSize + 500MB/pageSize = 700MB worth of pages.
			{PID: 11, Comm: "smaller-high-adj", RSSBytes: 200 * mb, OOMScoreAdj: 500},
		}
		victim, _, ok := SelectVictim(procs, totalMem)
		if !ok || victim.PID != 11 {
			t.Fatalf("SelectVictim = (pid=%d, ok=%v), want (pid=11, ok=true)", victim.PID, ok)
		}
	})

	t.Run("negative non-min adj is still killable as last resort", func(t *testing.T) {
		procs := []ProcessInfo{
			{PID: 10, Comm: "protected", RSSBytes: 500 * mb, OOMScoreAdj: OOMScoreAdjMin},
			{PID: 20, Comm: "low-priority-kill", RSSBytes: 10 * mb, OOMScoreAdj: -999},
		}
		victim, score, ok := SelectVictim(procs, totalMem)
		if !ok || victim.PID != 20 {
			t.Fatalf("SelectVictim = (pid=%d, ok=%v), want (pid=20, ok=true)", victim.PID, ok)
		}
		if score != 1 {
			t.Errorf("score = %d, want clamped minimum 1", score)
		}
	})

	t.Run("tie-break prefers higher oom_score_adj when clamped to 1", func(t *testing.T) {
		procs := []ProcessInfo{
			{PID: 30, Comm: "very-protected", RSSBytes: 100 * mb, OOMScoreAdj: -900},
			{PID: 20, Comm: "less-protected", RSSBytes: 100 * mb, OOMScoreAdj: -500},
		}
		victim, _, ok := SelectVictim(procs, totalMem)
		if !ok || victim.PID != 20 {
			t.Fatalf("SelectVictim = (pid=%d, ok=%v), want (pid=20, ok=true)", victim.PID, ok)
		}
	})

	t.Run("tie-break prefers higher RSS on equal score and adj", func(t *testing.T) {
		procs := []ProcessInfo{
			{PID: 50, Comm: "small", RSSBytes: 50 * mb, OOMScoreAdj: -900},
			{PID: 20, Comm: "large", RSSBytes: 150 * mb, OOMScoreAdj: -900},
		}
		victim, _, ok := SelectVictim(procs, totalMem)
		if !ok || victim.PID != 20 {
			t.Fatalf("SelectVictim = (pid=%d, ok=%v), want (pid=20, ok=true)", victim.PID, ok)
		}
	})

	t.Run("tie-break prefers higher PID (younger child) on equal score, adj, RSS", func(t *testing.T) {
		procs := []ProcessInfo{
			{PID: 10, Comm: "parent", RSSBytes: 300 * mb, OOMScoreAdj: 0},
			{PID: 55, Comm: "child", RSSBytes: 300 * mb, OOMScoreAdj: 0},
			{PID: 25, Comm: "sibling", RSSBytes: 300 * mb, OOMScoreAdj: 0},
		}
		victim, _, ok := SelectVictim(procs, totalMem)
		if !ok || victim.PID != 55 {
			t.Fatalf("SelectVictim = (pid=%d, ok=%v), want (pid=55, ok=true)", victim.PID, ok)
		}
	})

	t.Run("sub-page RSS still scores at least 1", func(t *testing.T) {
		score, ok := BadnessScore(ProcessInfo{PID: 5, RSSBytes: hostarch.PageSize / 2}, totalMem)
		if !ok || score != 1 {
			t.Errorf("BadnessScore = (%d, %v), want (1, true)", score, ok)
		}
	})

	t.Run("overflow-safe on MaxUint64 inputs", func(t *testing.T) {
		score, ok := BadnessScore(ProcessInfo{PID: 5, RSSBytes: math.MaxUint64, OOMScoreAdj: OOMScoreAdjMax}, math.MaxUint64)
		if !ok || score <= 0 {
			t.Errorf("BadnessScore(MaxUint64) = (%d, %v), want positive score", score, ok)
		}
	})
}

func TestStepCooldownAndEmergencyEscalation(t *testing.T) {
	const limit = 1000 * mb
	// threshold = 850 MB, emergency = 925 MB.
	o := New(nil, Opts{
		MemoryLimitBytes: limit,
		ThresholdPct:     85,
		KillCooldown:     200 * time.Millisecond,
	})

	var (
		currentUsage uint64
		procs        []ProcessInfo
		killed       []kernel.ThreadID
		paused       bool
		evictStarted bool
	)
	o.measureUsageFn = func() (uint64, error) { return currentUsage, nil }
	o.snapshotProcsFn = func() []ProcessInfo {
		out := make([]ProcessInfo, len(procs))
		copy(out, procs)
		return out
	}
	o.killVictimFn = func(p ProcessInfo) error {
		killed = append(killed, p.PID)
		return nil
	}
	o.tryEvictFn = func() bool { return evictStarted }
	o.isPausedFn = func() bool { return paused }

	procs = []ProcessInfo{
		{PID: 1, Comm: "init", RSSBytes: 50 * mb, IsGlobalInit: true},
		{PID: 10, Comm: "harness", RSSBytes: 200 * mb, OOMScoreAdj: OOMScoreAdjMin},
		{PID: 42, Comm: "hog1", RSSBytes: 500 * mb, OOMScoreAdj: 0},
		{PID: 43, Comm: "hog2", RSSBytes: 200 * mb, OOMScoreAdj: 0},
	}

	now := time.Unix(1000, 0)

	// 1. Below threshold: nothing killed.
	currentUsage = 800 * mb
	o.step(now)
	if len(killed) != 0 {
		t.Fatalf("killed %v below threshold, want none", killed)
	}

	// 2. Paused kernel: nothing killed even above threshold.
	paused = true
	currentUsage = 900 * mb
	o.step(now)
	if len(killed) != 0 {
		t.Fatalf("killed %v while kernel paused, want none", killed)
	}
	paused = false

	// 3. Cross threshold: hog1 (pid 42) is killed.
	currentUsage = 870 * mb
	o.step(now)
	if len(killed) != 1 || killed[0] != 42 {
		t.Fatalf("killed = %v, want [42]", killed)
	}

	// 4. Within cooldown, usage flat (870 MB < emergency 925 MB): must NOT
	// kill hog2 while hog1 is still exiting and releasing pages.
	o.step(now.Add(50 * time.Millisecond))
	if len(killed) != 1 {
		t.Fatalf("killed = %v during cooldown with flat usage, want [42]", killed)
	}

	// 5. Within cooldown, usage climbs past emergency (940 MB > 925 MB and
	// > lastKillUsage 870 MB): bypass cooldown, skip recently-killed pid 42,
	// and kill hog2 (pid 43).
	currentUsage = 940 * mb
	o.step(now.Add(80 * time.Millisecond))
	if len(killed) != 2 || killed[1] != 43 {
		t.Fatalf("killed = %v after emergency escalation, want [42 43]", killed)
	}

	// 6. After cooldown expires, remaining processes are only PID 1 and
	// oom_score_adj=-1000 harness: must NOT kill either of them.
	procs = procs[:2]
	currentUsage = 950 * mb
	o.step(now.Add(500 * time.Millisecond))
	if len(killed) != 2 {
		t.Fatalf("killed = %v when only protected processes remain, want [42 43]", killed)
	}
}

func TestStepCooldownExpiryKillsSecondVictim(t *testing.T) {
	const limit = 1000 * mb
	o := New(nil, Opts{
		MemoryLimitBytes: limit,
		ThresholdPct:     85,
		KillCooldown:     200 * time.Millisecond,
	})

	var (
		procs = []ProcessInfo{
			{PID: 42, Comm: "hog1", RSSBytes: 500 * mb},
			{PID: 43, Comm: "hog2", RSSBytes: 300 * mb},
		}
		killed []kernel.ThreadID
	)
	o.measureUsageFn = func() (uint64, error) { return 860 * mb, nil }
	o.snapshotProcsFn = func() []ProcessInfo {
		out := make([]ProcessInfo, len(procs))
		copy(out, procs)
		return out
	}
	o.killVictimFn = func(p ProcessInfo) error {
		killed = append(killed, p.PID)
		return nil
	}
	o.tryEvictFn = func() bool { return false }
	o.isPausedFn = func() bool { return false }

	now := time.Unix(1500, 0)

	// Kill hog1.
	o.step(now)
	if len(killed) != 1 || killed[0] != 42 {
		t.Fatalf("killed = %v, want [42]", killed)
	}

	// Simulate hog1 exiting, but total usage still remains above threshold.
	procs = procs[1:]

	// Still inside cooldown: do not kill hog2 yet.
	o.step(now.Add(199 * time.Millisecond))
	if len(killed) != 1 {
		t.Fatalf("killed = %v before cooldown expired, want [42]", killed)
	}

	// Cooldown expired and usage still >= threshold: kill hog2.
	o.step(now.Add(200 * time.Millisecond))
	if len(killed) != 2 || killed[1] != 43 {
		t.Fatalf("killed = %v after cooldown expired, want [42 43]", killed)
	}
}

func TestStepEvictionGrace(t *testing.T) {
	const limit = 1000 * mb

	t.Run("eviction fails to relieve pressure", func(t *testing.T) {
		o := New(nil, Opts{
			MemoryLimitBytes: limit,
			ThresholdPct:     85,
			KillCooldown:     200 * time.Millisecond,
		})

		currentUsage := uint64(860 * mb)
		var (
			evictCalls int
			killed     []kernel.ThreadID
		)
		o.measureUsageFn = func() (uint64, error) { return currentUsage, nil }
		o.snapshotProcsFn = func() []ProcessInfo {
			return []ProcessInfo{{PID: 42, Comm: "worker", RSSBytes: 400 * mb}}
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool {
			evictCalls++
			return true
		}
		o.isPausedFn = func() bool { return false }

		now := time.Unix(2000, 0)

		// First check triggers eviction and waits defaultEvictGrace before killing.
		o.step(now)
		if evictCalls != 1 || len(killed) != 0 {
			t.Fatalf("after first step: evictCalls=%d killed=%v, want evictCalls=1 killed=[]", evictCalls, killed)
		}

		// Mid-grace: still waits.
		o.step(now.Add(defaultEvictGrace / 2))
		if len(killed) != 0 {
			t.Fatalf("killed=%v during eviction grace, want none", killed)
		}

		// After grace expires and usage is still >= threshold: kills victim.
		o.step(now.Add(defaultEvictGrace))
		if len(killed) != 1 || killed[0] != 42 {
			t.Fatalf("killed=%v after eviction grace expired, want [42]", killed)
		}
	})

	t.Run("eviction relieves pressure avoids kill", func(t *testing.T) {
		o := New(nil, Opts{
			MemoryLimitBytes: limit,
			ThresholdPct:     85,
		})
		currentUsage := uint64(860 * mb)
		var killed []kernel.ThreadID
		o.measureUsageFn = func() (uint64, error) { return currentUsage, nil }
		o.snapshotProcsFn = func() []ProcessInfo {
			return []ProcessInfo{{PID: 42, Comm: "worker", RSSBytes: 400 * mb}}
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return true }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(2100, 0)
		o.step(now)
		currentUsage = 700 * mb
		o.step(now.Add(defaultEvictGrace))
		if len(killed) != 0 {
			t.Fatalf("killed=%v after eviction relieved pressure, want none", killed)
		}
	})

	t.Run("emergency pressure kills immediately without waiting for eviction grace", func(t *testing.T) {
		o := New(nil, Opts{
			MemoryLimitBytes: limit,
			ThresholdPct:     85,
		})
		var killed []kernel.ThreadID
		o.measureUsageFn = func() (uint64, error) { return 950 * mb, nil }
		o.snapshotProcsFn = func() []ProcessInfo {
			return []ProcessInfo{{PID: 42, Comm: "worker", RSSBytes: 400 * mb}}
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return true }
		o.isPausedFn = func() bool { return false }

		o.step(time.Unix(2200, 0))
		if len(killed) != 1 || killed[0] != 42 {
			t.Fatalf("killed=%v at emergency usage, want immediate kill of [42]", killed)
		}
	})
}

func TestDisabledStartStopIsNoop(t *testing.T) {
	for _, opts := range []Opts{
		{MemoryLimitBytes: 0, ThresholdPct: 85},
		{MemoryLimitBytes: 1 * gb, ThresholdPct: 0},
		{MemoryLimitBytes: 0, ThresholdPct: 0, HostThresholdPct: 90, HostMeminfoFD: nil},
		{MemoryLimitBytes: 0, ThresholdPct: 0, HostThresholdPct: 100},
	} {
		o := New(nil, opts)
		o.Start()
		o.mu.Lock()
		running := o.running
		o.mu.Unlock()
		if running {
			t.Errorf("OOMKiller with opts=%+v started running, want disabled", opts)
		}
		o.Stop()
		o.Close()
	}
}

func TestStartStopRestartLifecycle(t *testing.T) {
	o := New(nil, Opts{
		MemoryLimitBytes: 1000 * mb,
		ThresholdPct:     85,
		CheckInterval:    5 * time.Millisecond,
	})

	var checks atomic.Int64
	o.measureUsageFn = func() (uint64, error) {
		checks.Add(1)
		return 100 * mb, nil
	}
	o.isPausedFn = func() bool { return false }

	// Stop before Start is a safe no-op.
	o.Stop()

	// Start, trigger fast-path wakeup, wait for at least one check, then Stop.
	o.Start()
	o.Start() // idempotent
	o.notifyPressure()

	deadline := time.Now().Add(time.Second)
	for checks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if checks.Load() == 0 {
		t.Fatal("expected at least one memory check after Start + notifyPressure")
	}

	o.Stop()
	o.Stop() // idempotent

	// Restart (simulating checkpoint save with resume).
	before := checks.Load()
	o.Start()
	o.notifyPressure()
	deadline = time.Now().Add(time.Second)
	for checks.Load() == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if checks.Load() == before {
		t.Fatal("expected memory check after restart")
	}
	o.Stop()
}

func TestParseMemInfo(t *testing.T) {
	const kb = uint64(1024)

	t.Run("prefers MemAvailable when present", func(t *testing.T) {
		raw := "MemTotal:       16384000 kB\n" +
			"MemFree:         1000000 kB\n" +
			"MemAvailable:    2048000 kB\n" +
			"Buffers:          256000 kB\n" +
			"Cached:           512000 kB\n"
		info, err := ParseMemInfo([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMemInfo failed: %v", err)
		}
		if info.TotalBytes != 16384000*kb || info.AvailableBytes != 2048000*kb || info.UsedBytes != (16384000-2048000)*kb {
			t.Errorf("ParseMemInfo = %+v, want total=%d avail=%d used=%d",
				info, 16384000*kb, 2048000*kb, (16384000-2048000)*kb)
		}
	})

	t.Run("falls back to MemFree + Buffers + Cached when MemAvailable absent", func(t *testing.T) {
		raw := "MemTotal:       10000000 kB\n" +
			"MemFree:          500000 kB\n" +
			"Buffers:          200000 kB\n" +
			"Cached:           300000 kB\n" +
			"SwapTotal:             0 kB\n"
		info, err := ParseMemInfo([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMemInfo failed: %v", err)
		}
		wantAvail := uint64(1000000) * kb
		if info.TotalBytes != 10000000*kb || info.AvailableBytes != wantAvail || info.UsedBytes != 9000000*kb {
			t.Errorf("ParseMemInfo = %+v, want total=%d avail=%d used=%d",
				info, 10000000*kb, wantAvail, 9000000*kb)
		}
	})

	t.Run("falls back to MemFree alone when Buffers and Cached absent", func(t *testing.T) {
		raw := "MemTotal: 4000 kB\r\nMemFree: 1000 kB\r\n"
		info, err := ParseMemInfo([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMemInfo failed: %v", err)
		}
		if info.TotalBytes != 4000*kb || info.AvailableBytes != 1000*kb || info.UsedBytes != 3000*kb {
			t.Errorf("ParseMemInfo = %+v, want total=%d avail=%d used=%d",
				info, 4000*kb, 1000*kb, 3000*kb)
		}
	})

	t.Run("clamps MemAvailable greater than MemTotal", func(t *testing.T) {
		raw := "MemTotal: 1000 kB\nMemAvailable: 2500 kB\n"
		info, err := ParseMemInfo([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMemInfo failed: %v", err)
		}
		if info.TotalBytes != 1000*kb || info.AvailableBytes != 1000*kb || info.UsedBytes != 0 {
			t.Errorf("ParseMemInfo = %+v, want clamped avail=%d used=0", info, 1000*kb)
		}
	})

	t.Run("clamps fallback MemFree+Buffers+Cached greater than MemTotal", func(t *testing.T) {
		raw := "MemTotal: 1000 kB\nMemFree: 600 kB\nBuffers: 300 kB\nCached: 300 kB"
		info, err := ParseMemInfo([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMemInfo failed: %v", err)
		}
		if info.AvailableBytes != 1000*kb || info.UsedBytes != 0 {
			t.Errorf("ParseMemInfo = %+v, want clamped avail=%d used=0", info, 1000*kb)
		}
	})

	t.Run("accepts raw bytes without kB unit", func(t *testing.T) {
		raw := "MemTotal:\t8192\nMemAvailable:\t2048\n"
		info, err := ParseMemInfo([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMemInfo failed: %v", err)
		}
		if info.TotalBytes != 8192 || info.AvailableBytes != 2048 || info.UsedBytes != 6144 {
			t.Errorf("ParseMemInfo = %+v, want total=8192 avail=2048 used=6144", info)
		}
	})

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "missing MemTotal", raw: "MemAvailable: 1024 kB\n"},
		{name: "zero MemTotal", raw: "MemTotal: 0 kB\nMemAvailable: 0 kB\n"},
		{name: "missing available and free", raw: "MemTotal: 1024 kB\nBuffers: 100 kB\n"},
		{name: "malformed MemTotal non-numeric", raw: "MemTotal: abc kB\nMemAvailable: 100 kB\n"},
		{name: "malformed MemAvailable unit", raw: "MemTotal: 1024 kB\nMemAvailable: 100 MB\n"},
		{name: "malformed trailing token", raw: "MemTotal: 1024 kB extra\nMemAvailable: 100 kB\n"},
		{name: "overflow kB", raw: "MemTotal: 18446744073709551615 kB\nMemAvailable: 100 kB\n"},
		{name: "overflow uint64", raw: "MemTotal: 99999999999999999999999 kB\nMemAvailable: 100 kB\n"},
	} {
		t.Run("error/"+tc.name, func(t *testing.T) {
			if info, err := ParseMemInfo([]byte(tc.raw)); err == nil {
				t.Errorf("ParseMemInfo(%q) = %+v, want error", tc.raw, info)
			}
		})
	}
}

func TestReadMemInfoFD(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "meminfo")
	first := "MemTotal:       10000000 kB\nMemFree:         1000000 kB\nMemAvailable:    2000000 kB\n"
	if err := os.WriteFile(path, []byte(first), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	rawFD, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("unix.Open failed: %v", err)
	}
	f := fd.New(rawFD)
	defer f.Close()

	var buf [meminfoReadBufSize]byte
	info, err := readMemInfoFD(f.FD(), buf[:])
	if err != nil {
		t.Fatalf("first readMemInfoFD failed: %v", err)
	}
	if info.TotalBytes != 10000000*1024 || info.AvailableBytes != 2000000*1024 {
		t.Fatalf("first readMemInfoFD = %+v, unexpected values", info)
	}

	// Update file in place and verify pread from offset 0 observes fresh contents.
	second := "MemTotal:       10000000 kB\nMemFree:          100000 kB\nMemAvailable:     500000 kB\n"
	if err := os.WriteFile(path, []byte(second), 0o644); err != nil {
		t.Fatalf("WriteFile update failed: %v", err)
	}
	info, err = readMemInfoFD(f.FD(), buf[:])
	if err != nil {
		t.Fatalf("second readMemInfoFD failed: %v", err)
	}
	if info.AvailableBytes != 500000*1024 || info.UsedBytes != 9500000*1024 {
		t.Fatalf("second readMemInfoFD = %+v, want avail=%d used=%d", info, 500000*1024, 9500000*1024)
	}

	// Empty file returns io.EOF.
	emptyPath := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatalf("WriteFile empty failed: %v", err)
	}
	emptyRawFD, err := unix.Open(emptyPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("unix.Open empty failed: %v", err)
	}
	emptyFD := fd.New(emptyRawFD)
	defer emptyFD.Close()
	if _, err := readMemInfoFD(emptyFD.FD(), buf[:]); !errors.Is(err, io.EOF) {
		t.Errorf("readMemInfoFD(empty) err = %v, want io.EOF", err)
	}

	// Invalid FD returns error.
	if _, err := readMemInfoFD(-1, buf[:]); err == nil {
		t.Errorf("readMemInfoFD(-1) succeeded, want error")
	}
}

func TestHostUsageThresholds(t *testing.T) {
	// Exact integer percentage floor(used * 100 / total) >= thresholdPct.
	if hostUsageMeetsThreshold(900, 1001, 90) {
		t.Errorf("900/1001 (89.9%%) unexpectedly met 90%% threshold")
	}
	if !hostUsageMeetsThreshold(901, 1001, 90) {
		t.Errorf("901/1001 (90.0%%) did not meet 90%% threshold")
	}
	if hostUsageMeetsThreshold(900, 1000, 0) || hostUsageMeetsThreshold(900, 1000, 100) || hostUsageMeetsThreshold(900, 0, 90) {
		t.Errorf("invalid threshold or zero total should return false")
	}

	// Emergency halfway mark: 90% -> 95.0%, 99% -> 99.5%.
	if hostUsageMeetsEmergency(949, 1000, 90) {
		t.Errorf("94.9%% unexpectedly met 90%% emergency mark (95%%)")
	}
	if !hostUsageMeetsEmergency(950, 1000, 90) {
		t.Errorf("95.0%% did not meet 90%% emergency mark (95%%)")
	}
	if hostUsageMeetsEmergency(994, 1000, 99) {
		t.Errorf("99.4%% unexpectedly met 99%% emergency mark (99.5%%)")
	}
	if !hostUsageMeetsEmergency(995, 1000, 99) {
		t.Errorf("99.5%% did not meet 99%% emergency mark (99.5%%)")
	}

	// Overflow safety on MaxUint64.
	maxHalf := uint64(math.MaxUint64) / 2
	if hostUsageMeetsThreshold(maxHalf, math.MaxUint64, 90) {
		t.Errorf("50%% of MaxUint64 unexpectedly met 90%% threshold")
	}
	if !hostUsageMeetsThreshold(math.MaxUint64-1, math.MaxUint64, 99) {
		t.Errorf("99.999%% of MaxUint64 did not meet 99%% threshold")
	}
	if !hostUsageMeetsEmergency(math.MaxUint64-1, math.MaxUint64, 99) {
		t.Errorf("99.999%% of MaxUint64 did not meet 99%% emergency threshold")
	}
	if got := usagePercent(math.MaxUint64-1, math.MaxUint64); got != 99 {
		t.Errorf("usagePercent(MaxUint64-1, MaxUint64) = %d, want 99", got)
	}
}

func makeHostMemInfo(total, used uint64) HostMemInfo {
	if used > total {
		used = total
	}
	return HostMemInfo{
		TotalBytes:     total,
		AvailableBytes: total - used,
		UsedBytes:      used,
	}
}

func TestHostPressureKillAndFairnessFloor(t *testing.T) {
	const hostTotal = 16 * gb
	o := New(nil, Opts{
		HostThresholdPct:    90,
		HostMinSandboxBytes: 256 * mb,
		KillCooldown:        200 * time.Millisecond,
	})

	var (
		sandboxUsed uint64
		hostInfo    HostMemInfo
		hostReads   int
		killed      []kernel.ThreadID
	)
	o.measureUsageFn = func() (uint64, error) { return sandboxUsed, nil }
	o.measureHostFn = func() (HostMemInfo, error) {
		hostReads++
		return hostInfo, nil
	}
	o.snapshotProcsFn = func() []ProcessInfo {
		return []ProcessInfo{
			{PID: 1, Comm: "init", RSSBytes: 50 * mb, IsGlobalInit: true},
			{PID: 42, Comm: "worker", RSSBytes: 400 * mb, OOMScoreAdj: 0},
		}
	}
	o.killVictimFn = func(p ProcessInfo) error {
		killed = append(killed, p.PID)
		return nil
	}
	o.tryEvictFn = func() bool { return false }
	o.isPausedFn = func() bool { return false }

	now := time.Unix(3000, 0)

	// 1. Fairness floor: host is at 95% (>= 90%), but this sandbox only uses
	// 128 MB (< 256 MB floor). Must NOT kill and must NOT even read /proc/meminfo.
	sandboxUsed = 128 * mb
	hostInfo = makeHostMemInfo(hostTotal, hostTotal*95/100)
	o.step(now)
	if len(killed) != 0 {
		t.Fatalf("killed = %v below fairness floor, want none", killed)
	}
	if hostReads != 0 {
		t.Fatalf("hostReads = %d below fairness floor, want 0 (skip /proc/meminfo reads for small sandboxes)", hostReads)
	}

	// 2. Sandbox at 500 MB (>= 256 MB floor), but host is at 85% (< 90%).
	sandboxUsed = 500 * mb
	hostInfo = makeHostMemInfo(hostTotal, hostTotal*85/100)
	o.step(now.Add(1 * time.Second))
	if len(killed) != 0 {
		t.Fatalf("killed = %v with host at 85%% (< 90%%), want none", killed)
	}
	if hostReads != 1 {
		t.Fatalf("hostReads = %d, want 1", hostReads)
	}

	// 3. Sandbox at 500 MB (>= 256 MB floor) and host reaches 92% (>= 90%):
	// kills worker (pid 42).
	hostInfo = makeHostMemInfo(hostTotal, hostTotal*92/100)
	o.step(now.Add(2 * time.Second))
	if len(killed) != 1 || killed[0] != 42 {
		t.Fatalf("killed = %v under host pressure, want [42]", killed)
	}

	// 4. Zero fairness floor allows killing even when sandboxUsed is small.
	oZeroFloor := New(nil, Opts{
		HostThresholdPct:    90,
		HostMinSandboxBytes: 0,
	})
	var zeroFloorKilled []kernel.ThreadID
	oZeroFloor.measureUsageFn = func() (uint64, error) { return 32 * mb, nil }
	oZeroFloor.measureHostFn = func() (HostMemInfo, error) { return makeHostMemInfo(hostTotal, hostTotal*91/100), nil }
	oZeroFloor.snapshotProcsFn = func() []ProcessInfo {
		return []ProcessInfo{{PID: 77, Comm: "small-worker", RSSBytes: 20 * mb}}
	}
	oZeroFloor.killVictimFn = func(p ProcessInfo) error {
		zeroFloorKilled = append(zeroFloorKilled, p.PID)
		return nil
	}
	oZeroFloor.tryEvictFn = func() bool { return false }
	oZeroFloor.isPausedFn = func() bool { return false }
	oZeroFloor.step(now)
	if len(zeroFloorKilled) != 1 || zeroFloorKilled[0] != 77 {
		t.Fatalf("zeroFloorKilled = %v with HostMinSandboxBytes=0, want [77]", zeroFloorKilled)
	}
}

func TestHostPressureProtectsPID1AndOOMScoreAdjMin(t *testing.T) {
	const hostTotal = 16 * gb
	o := New(nil, Opts{
		HostThresholdPct:    90,
		HostMinSandboxBytes: 256 * mb,
	})

	procs := []ProcessInfo{
		{PID: 1, Comm: "init", RSSBytes: 800 * mb, OOMScoreAdj: 1000, IsGlobalInit: true},
		{PID: 10, Comm: "supervisor", RSSBytes: 700 * mb, OOMScoreAdj: OOMScoreAdjMin},
		{PID: 55, Comm: "child", RSSBytes: 100 * mb, OOMScoreAdj: 0},
	}
	var killed []kernel.ThreadID
	o.measureUsageFn = func() (uint64, error) { return 1600 * mb, nil }
	o.measureHostFn = func() (HostMemInfo, error) { return makeHostMemInfo(hostTotal, hostTotal*98/100), nil }
	o.snapshotProcsFn = func() []ProcessInfo {
		out := make([]ProcessInfo, len(procs))
		copy(out, procs)
		return out
	}
	o.killVictimFn = func(p ProcessInfo) error {
		killed = append(killed, p.PID)
		return nil
	}
	o.tryEvictFn = func() bool { return false }
	o.isPausedFn = func() bool { return false }

	now := time.Unix(3500, 0)
	// Emergency host pressure (98%): must kill child (pid 55), never PID 1 or oom_score_adj=-1000.
	o.step(now)
	if len(killed) != 1 || killed[0] != 55 {
		t.Fatalf("killed = %v, want [55]", killed)
	}

	// Only PID 1 and oom_score_adj=-1000 remain: must not kill either.
	procs = procs[:2]
	o.step(now.Add(1 * time.Second))
	if len(killed) != 1 {
		t.Fatalf("killed = %v when only protected processes remain under host pressure, want [55]", killed)
	}
}

func TestHostPressureAntiStampedeBackoff(t *testing.T) {
	const hostTotal = 16 * gb

	t.Run("backs off after eviction grace when another sandbox relieves host RAM", func(t *testing.T) {
		o := New(nil, Opts{
			HostThresholdPct:    90,
			HostMinSandboxBytes: 256 * mb,
			KillCooldown:        200 * time.Millisecond,
		})
		hostInfo := makeHostMemInfo(hostTotal, hostTotal*92/100)
		var (
			hostReads int
			killed    []kernel.ThreadID
		)
		o.measureUsageFn = func() (uint64, error) { return 500 * mb, nil }
		o.measureHostFn = func() (HostMemInfo, error) {
			hostReads++
			return hostInfo, nil
		}
		o.snapshotProcsFn = func() []ProcessInfo {
			return []ProcessInfo{{PID: 42, Comm: "worker", RSSBytes: 400 * mb}}
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return true }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(4000, 0)
		// First step reads host (92%), starts eviction grace (20ms).
		o.step(now)
		if len(killed) != 0 || hostReads != 1 {
			t.Fatalf("after first step: killed=%v hostReads=%d, want [] and 1", killed, hostReads)
		}

		// Another sandbox frees host RAM down to 70% while we are still inside
		// defaultHostReadInterval (250ms).
		hostInfo = makeHostMemInfo(hostTotal, hostTotal*70/100)

		// Eviction grace expires at +20ms (< 250ms cache TTL): anti-stampede
		// re-check must force a fresh host read and back off without killing.
		o.step(now.Add(defaultEvictGrace))
		if len(killed) != 0 {
			t.Fatalf("killed = %v after another sandbox relieved host pressure, want none", killed)
		}
		if hostReads != 2 {
			t.Fatalf("hostReads = %d, want 2 (fresh anti-stampede re-check)", hostReads)
		}
	})

	t.Run("backs off after cooldown when another sandbox relieves host RAM", func(t *testing.T) {
		o := New(nil, Opts{
			HostThresholdPct:    90,
			HostMinSandboxBytes: 256 * mb,
			KillCooldown:        200 * time.Millisecond, // intentionally < defaultHostReadInterval (250ms)
		})
		hostInfo := makeHostMemInfo(hostTotal, hostTotal*92/100)
		procs := []ProcessInfo{
			{PID: 42, Comm: "hog1", RSSBytes: 400 * mb},
			{PID: 43, Comm: "hog2", RSSBytes: 300 * mb},
		}
		var (
			hostReads int
			killed    []kernel.ThreadID
		)
		o.measureUsageFn = func() (uint64, error) { return 700 * mb, nil }
		o.measureHostFn = func() (HostMemInfo, error) {
			hostReads++
			return hostInfo, nil
		}
		o.snapshotProcsFn = func() []ProcessInfo {
			out := make([]ProcessInfo, len(procs))
			copy(out, procs)
			return out
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(4100, 0)
		// Kill hog1.
		o.step(now)
		if len(killed) != 1 || killed[0] != 42 || hostReads != 1 {
			t.Fatalf("after first kill: killed=%v hostReads=%d, want [42] and 1", killed, hostReads)
		}
		procs = procs[1:]

		// Inside cooldown (+100ms): must NOT kill hog2 and must NOT re-read /proc/meminfo.
		o.step(now.Add(100 * time.Millisecond))
		if len(killed) != 1 || hostReads != 1 {
			t.Fatalf("during cooldown: killed=%v hostReads=%d, want [42] and 1", killed, hostReads)
		}

		// Host pressure drops to 75% before cooldown expires (still < 250ms TTL).
		hostInfo = makeHostMemInfo(hostTotal, hostTotal*75/100)
		o.step(now.Add(200 * time.Millisecond))
		if len(killed) != 1 {
			t.Fatalf("killed = %v after cooldown when host pressure relieved, want [42]", killed)
		}
		if hostReads != 2 {
			t.Fatalf("hostReads = %d, want 2 (fresh anti-stampede re-check)", hostReads)
		}
	})

	t.Run("escalates during long cooldown only if host climbs past emergency", func(t *testing.T) {
		o := New(nil, Opts{
			HostThresholdPct:    90, // emergency = 95%
			HostMinSandboxBytes: 256 * mb,
			KillCooldown:        1 * time.Second,
		})
		hostInfo := makeHostMemInfo(hostTotal, hostTotal*96/100)
		procs := []ProcessInfo{
			{PID: 42, Comm: "hog1", RSSBytes: 400 * mb},
			{PID: 43, Comm: "hog2", RSSBytes: 300 * mb},
		}
		var killed []kernel.ThreadID
		o.measureUsageFn = func() (uint64, error) { return 700 * mb, nil }
		o.measureHostFn = func() (HostMemInfo, error) { return hostInfo, nil }
		o.snapshotProcsFn = func() []ProcessInfo {
			out := make([]ProcessInfo, len(procs))
			copy(out, procs)
			return out
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(4200, 0)
		o.step(now)
		if len(killed) != 1 || killed[0] != 42 {
			t.Fatalf("killed = %v, want [42]", killed)
		}

		// After hostReadInterval (+300ms, still inside 1s cooldown) with flat
		// host usage (96% == lastKillHostUsage): do not escalate yet.
		o.step(now.Add(300 * time.Millisecond))
		if len(killed) != 1 {
			t.Fatalf("killed = %v with flat host usage during cooldown, want [42]", killed)
		}

		// Host climbs further to 98% (> lastKillHostUsage) at +600ms: escalate,
		// skip recently-killed pid 42, kill hog2 (pid 43).
		hostInfo = makeHostMemInfo(hostTotal, hostTotal*98/100)
		o.step(now.Add(600 * time.Millisecond))
		if len(killed) != 2 || killed[1] != 43 {
			t.Fatalf("killed = %v after host emergency climb, want [42 43]", killed)
		}
	})
}

func TestHostPressureRateLimit(t *testing.T) {
	const hostTotal = 16 * gb
	o := New(nil, Opts{
		HostThresholdPct:    90,
		HostMinSandboxBytes: 256 * mb,
	})
	var hostReads int
	o.measureUsageFn = func() (uint64, error) { return 500 * mb, nil }
	o.measureHostFn = func() (HostMemInfo, error) {
		hostReads++
		return makeHostMemInfo(hostTotal, hostTotal*70/100), nil
	}
	o.isPausedFn = func() bool { return false }

	base := time.Unix(4500, 0)
	// Rapid checks every 50ms over 200ms should only perform 1 host read.
	for i := 0; i < 5; i++ {
		o.step(base.Add(time.Duration(i) * 50 * time.Millisecond))
	}
	if hostReads != 1 {
		t.Fatalf("hostReads = %d over 200ms (< %v interval), want 1", hostReads, defaultHostReadInterval)
	}

	// At +250ms, cache expires and a second host read occurs.
	o.step(base.Add(defaultHostReadInterval))
	if hostReads != 2 {
		t.Fatalf("hostReads = %d at %v, want 2", hostReads, defaultHostReadInterval)
	}
}

func TestHostOnlyModeAndDualMode(t *testing.T) {
	const hostTotal = 16 * gb

	t.Run("host-only mode defaults CheckInterval and uses host total for oom_score_adj", func(t *testing.T) {
		o := New(nil, Opts{
			MemoryLimitBytes:    0,
			ThresholdPct:        0,
			HostThresholdPct:    90,
			HostMinSandboxBytes: 256 * mb,
		})
		if o.CheckInterval != DefaultHostCheckInterval {
			t.Errorf("CheckInterval = %v, want %v", o.CheckInterval, DefaultHostCheckInterval)
		}
		var killed []kernel.ThreadID
		o.measureUsageFn = func() (uint64, error) { return 600 * mb, nil }
		o.measureHostFn = func() (HostMemInfo, error) { return makeHostMemInfo(hostTotal, hostTotal*91/100), nil }
		o.snapshotProcsFn = func() []ProcessInfo {
			return []ProcessInfo{
				{PID: 10, Comm: "big-neutral", RSSBytes: 400 * mb, OOMScoreAdj: 0},
				// With scoreTotalMem falling back to hostTotal (16 GiB),
				// adj=+100 adds 1.6 GiB worth of pages, outweighing pid 10.
				{PID: 11, Comm: "smaller-high-adj", RSSBytes: 100 * mb, OOMScoreAdj: 100},
			}
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }

		o.step(time.Unix(5000, 0))
		if len(killed) != 1 || killed[0] != 11 {
			t.Fatalf("killed = %v, want [11] (oom_score_adj scaled by host TotalBytes)", killed)
		}
	})

	t.Run("dual mode supports both sandbox_limit and host_pressure triggers", func(t *testing.T) {
		o := New(nil, Opts{
			MemoryLimitBytes:    1000 * mb,
			ThresholdPct:        85, // sandbox threshold = 850 MB
			HostThresholdPct:    90,
			HostMinSandboxBytes: 256 * mb,
			KillCooldown:        200 * time.Millisecond,
		})
		if o.CheckInterval != DefaultCheckInterval {
			t.Errorf("CheckInterval = %v, want %v", o.CheckInterval, DefaultCheckInterval)
		}

		var (
			sandboxUsed uint64
			hostInfo    = makeHostMemInfo(hostTotal, hostTotal*92/100)
			hostReads   int
			killed      []kernel.ThreadID
		)
		o.measureUsageFn = func() (uint64, error) { return sandboxUsed, nil }
		o.measureHostFn = func() (HostMemInfo, error) {
			hostReads++
			return hostInfo, nil
		}
		o.snapshotProcsFn = func() []ProcessInfo {
			return []ProcessInfo{
				{PID: 42, Comm: "worker1", RSSBytes: 300 * mb},
				{PID: 43, Comm: "worker2", RSSBytes: 200 * mb},
			}
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(5100, 0)

		// 1. Sandbox exceeds its own threshold (900 MB >= 850 MB): triggers
		// sandbox_limit directly without reading /proc/meminfo.
		sandboxUsed = 900 * mb
		o.step(now)
		if len(killed) != 1 || killed[0] != 42 || o.lastKillTrigger != triggerSandboxLimit {
			t.Fatalf("sandbox trigger: killed=%v trigger=%v, want [42] sandbox_limit", killed, o.lastKillTrigger)
		}
		if hostReads != 0 {
			t.Fatalf("hostReads = %d when sandbox threshold already fired, want 0", hostReads)
		}

		// 2. Sandbox drops to 400 MB (< 850 MB sandbox threshold, >= 256 MB
		// fairness floor) while host is at 92%: after cooldown, triggers
		// host_pressure!
		sandboxUsed = 400 * mb
		o.step(now.Add(1 * time.Second))
		if len(killed) != 2 || o.lastKillTrigger != triggerHostPressure {
			t.Fatalf("host trigger: killed=%v trigger=%v, want 2 kills with host_pressure", killed, o.lastKillTrigger)
		}
		if hostReads != 1 {
			t.Fatalf("hostReads = %d, want 1", hostReads)
		}
	})
}

func TestHostMeminfoFDLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "meminfo")
	if err := os.WriteFile(path, []byte("MemTotal: 1000000 kB\nMemAvailable: 500000 kB\n"), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	rawFD, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("unix.Open failed: %v", err)
	}
	memFD := fd.New(rawFD)

	o := New(nil, Opts{
		HostThresholdPct:    90,
		HostMinSandboxBytes: 100 * mb,
		HostMeminfoFD:       memFD,
		CheckInterval:       5 * time.Millisecond,
	})
	var checks atomic.Int64
	o.measureUsageFn = func() (uint64, error) {
		checks.Add(1)
		return 200 * mb, nil
	}
	o.isPausedFn = func() bool { return false }

	// Start, wait for check, Stop (preserves FD for save/resume).
	o.Start()
	deadline := time.Now().Add(time.Second)
	for checks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if checks.Load() == 0 {
		t.Fatal("expected at least one check in host-only mode")
	}
	o.Stop()

	// FD must still be open after Stop (save-with-resume lifecycle).
	if _, err := unix.FcntlInt(uintptr(rawFD), unix.F_GETFD, 0); err != nil {
		t.Fatalf("host meminfo FD closed prematurely on Stop(): %v", err)
	}

	// Restart works with the preserved FD.
	before := checks.Load()
	o.Start()
	deadline = time.Now().Add(time.Second)
	for checks.Load() == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if checks.Load() == before {
		t.Fatal("expected check after restart in host-only mode")
	}

	// ReleaseHostMeminfoFD transfers ownership cleanly for checkpoint restore.
	transferred := o.ReleaseHostMeminfoFD()
	if transferred == nil || transferred.FD() != rawFD {
		t.Fatalf("ReleaseHostMeminfoFD() = %v, want fd %d", transferred, rawFD)
	}
	// Closing the old OOMKiller must not close the transferred FD.
	o.Close()
	if _, err := unix.FcntlInt(uintptr(rawFD), unix.F_GETFD, 0); err != nil {
		t.Fatalf("transferred FD closed by old OOMKiller.Close(): %v", err)
	}

	// New OOMKiller takes ownership, observes live pread pressure, and Close()
	// closes the underlying FD.
	if err := os.WriteFile(path, []byte("MemTotal: 1000000 kB\nMemAvailable: 50000 kB\n"), 0o644); err != nil {
		t.Fatalf("WriteFile pressure update failed: %v", err)
	}
	o2 := New(nil, Opts{
		HostThresholdPct:    90,
		HostMinSandboxBytes: 100 * mb,
		HostMeminfoFD:       transferred,
	})
	var killed []kernel.ThreadID
	o2.measureUsageFn = func() (uint64, error) { return 200 * mb, nil }
	o2.snapshotProcsFn = func() []ProcessInfo {
		return []ProcessInfo{{PID: 88, Comm: "hog", RSSBytes: 150 * mb}}
	}
	o2.killVictimFn = func(p ProcessInfo) error {
		killed = append(killed, p.PID)
		return nil
	}
	o2.tryEvictFn = func() bool { return false }
	o2.isPausedFn = func() bool { return false }
	o2.step(time.Unix(6000, 0))
	if len(killed) != 1 || killed[0] != 88 {
		t.Fatalf("live pread kill = %v, want [88]", killed)
	}

	o2.Close()
	o2.Close() // idempotent
	if _, err := unix.FcntlInt(uintptr(rawFD), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Errorf("F_GETFD after Close() err = %v, want EBADF", err)
	}
}

func TestLargeVictimTeardownProtectsSmallDaemon(t *testing.T) {
	const hostTotal = 128 * gb

	t.Run("host_pressure skips tiny remaining daemon while 26GiB victim drains", func(t *testing.T) {
		o := New(nil, Opts{
			MemoryLimitBytes:    40 * gb,
			ThresholdPct:        85,
			HostThresholdPct:    85,
			HostMinSandboxBytes: 256 * mb,
			KillCooldown:        200 * time.Millisecond,
		})
		hostUsed := uint64(hostTotal * 86 / 100)
		sandboxUsed := uint64(26*gb + 25*mb)
		procs := []ProcessInfo{
			{PID: 2, Comm: "adx-execd", RSSBytes: 25 * mb},
			{PID: 10, Comm: "python3", RSSBytes: 26 * gb},
		}
		var killed []kernel.ThreadID
		o.measureUsageFn = func() (uint64, error) { return sandboxUsed, nil }
		o.measureHostFn = func() (HostMemInfo, error) { return makeHostMemInfo(hostTotal, hostUsed), nil }
		o.snapshotProcsFn = func() []ProcessInfo {
			out := make([]ProcessInfo, len(procs))
			copy(out, procs)
			return out
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(7000, 0)
		// First check kills python3 (26 GiB).
		o.step(now)
		if len(killed) != 1 || killed[0] != 10 {
			t.Fatalf("first kill = %v, want [10]", killed)
		}
		// python3 is now exiting (gone from live snapshot) while MemoryFile
		// decommit of its 26 GiB is still in flight; another sandbox also pushes
		// host memory higher into emergency (94%).
		procs = []ProcessInfo{{PID: 2, Comm: "adx-execd", RSSBytes: 25 * mb}}
		hostUsed = uint64(hostTotal * 94 / 100)

		for _, delta := range []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1500 * time.Millisecond,
			4000 * time.Millisecond,
		} {
			o.step(now.Add(delta))
			if len(killed) != 1 {
				t.Fatalf("collateral kill at +%v: killed=%v, want only [10]", delta, killed)
			}
		}
	})

	t.Run("sandbox_limit waits for large victim MemoryFile drain instead of killing tiny daemon", func(t *testing.T) {
		o := New(nil, Opts{
			MemoryLimitBytes: 32 * gb,
			ThresholdPct:     85, // threshold ~27.2 GiB
			KillCooldown:     200 * time.Millisecond,
		})
		sandboxUsed := uint64(28*gb + 25*mb)
		procs := []ProcessInfo{
			{PID: 2, Comm: "adx-execd", RSSBytes: 25 * mb},
			{PID: 3, Comm: "claude", RSSBytes: 250 * mb},
			{PID: 10, Comm: "python3", RSSBytes: 28 * gb},
		}
		var killed []kernel.ThreadID
		o.measureUsageFn = func() (uint64, error) { return sandboxUsed, nil }
		o.snapshotProcsFn = func() []ProcessInfo {
			out := make([]ProcessInfo, len(procs))
			copy(out, procs)
			return out
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(7100, 0)
		o.step(now)
		if len(killed) != 1 || killed[0] != 10 {
			t.Fatalf("first kill = %v, want [10]", killed)
		}
		// Victim exited from snapshot, but 28 GiB is still draining for ~1.5s.
		procs = []ProcessInfo{
			{PID: 2, Comm: "adx-execd", RSSBytes: 25 * mb},
			{PID: 3, Comm: "claude", RSSBytes: 250 * mb},
		}
		for _, delta := range []time.Duration{
			250 * time.Millisecond,
			1000 * time.Millisecond,
			3000 * time.Millisecond,
		} {
			o.step(now.Add(delta))
			if len(killed) != 1 {
				t.Fatalf("collateral kill during sandbox_limit drain at +%v: killed=%v, want only [10]", delta, killed)
			}
		}

		// Once usage drops after drain and a new large hog bursts, OOM killer
		// resumes immediately without waiting out the full 5s cap.
		sandboxUsed = uint64(300 * mb)
		o.step(now.Add(1500 * time.Millisecond))
		sandboxUsed = uint64(28*gb + 300*mb)
		procs = append(procs, ProcessInfo{PID: 20, Comm: "hog2", RSSBytes: 28 * gb})
		o.step(now.Add(1600 * time.Millisecond))
		if len(killed) != 2 || killed[1] != 20 {
			t.Fatalf("second burst kill = %v, want [10 20]", killed)
		}
	})
}

func TestSelectVictimProtectsAncestorsOverLeafTools(t *testing.T) {
	const total = 16 * gb

	t.Run("prefers leaf tool over larger parent harness chain", func(t *testing.T) {
		procs := []ProcessInfo{
			{PID: 1, Comm: "init", RSSBytes: 10 * mb, IsGlobalInit: true},
			{PID: 2, ParentPID: 1, Comm: "adx-execd", RSSBytes: 25 * mb},
			{PID: 10, ParentPID: 2, Comm: "run.sh", RSSBytes: 5 * mb},
			{PID: 11, ParentPID: 10, Comm: "custom-agent", RSSBytes: 500 * mb},
			{PID: 20, ParentPID: 11, Comm: "bash", RSSBytes: 5 * mb},
			{PID: 21, ParentPID: 20, Comm: "pytest", RSSBytes: 250 * mb},
		}
		victim, _, ok := SelectVictim(procs, total)
		if !ok {
			t.Fatalf("SelectVictim returned ok=false")
		}
		if victim.PID != 21 {
			t.Fatalf("SelectVictim picked pid=%d (%s), want leaf tool pid=21 (pytest)", victim.PID, victim.Comm)
		}
	})

	t.Run("still kills runaway parent consuming >=50pct of limit even with tiny child", func(t *testing.T) {
		procs := []ProcessInfo{
			{PID: 1, Comm: "init", RSSBytes: 10 * mb, IsGlobalInit: true},
			{PID: 2, ParentPID: 1, Comm: "adx-execd", RSSBytes: 25 * mb},
			{PID: 11, ParentPID: 2, Comm: "leaky-parent", RSSBytes: 10 * gb},
			{PID: 21, ParentPID: 11, Comm: "sleep", RSSBytes: 2 * mb},
		}
		victim, _, ok := SelectVictim(procs, total)
		if !ok {
			t.Fatalf("SelectVictim returned ok=false")
		}
		if victim.PID != 11 {
			t.Fatalf("SelectVictim picked pid=%d (%s), want leaky-parent pid=11", victim.PID, victim.Comm)
		}
	})

	t.Run("picks largest leaf when multiple tool leaves exist", func(t *testing.T) {
		procs := []ProcessInfo{
			{PID: 2, ParentPID: 1, Comm: "adx-execd", RSSBytes: 25 * mb},
			{PID: 11, ParentPID: 2, Comm: "claude", RSSBytes: 400 * mb},
			{PID: 21, ParentPID: 11, Comm: "helper", RSSBytes: 200 * mb},
			{PID: 22, ParentPID: 11, Comm: "rustc", RSSBytes: 6 * gb},
		}
		victim, _, ok := SelectVictim(procs, total)
		if !ok {
			t.Fatalf("SelectVictim returned ok=false")
		}
		if victim.PID != 22 {
			t.Fatalf("SelectVictim picked pid=%d (%s), want largest leaf pid=22 (rustc)", victim.PID, victim.Comm)
		}
	})

	t.Run("preserves ancestor link through protected intermediate launcher", func(t *testing.T) {
		// 2 GiB sandbox under host pressure: agent (500 MiB) -> launcher
		// (oom_score_adj=-1000, RSS=0 retained for parent link) -> tool (250 MiB).
		const sandboxLimit = 2 * gb
		procs := []ProcessInfo{
			{PID: 1, Comm: "init", IsGlobalInit: true},
			{PID: 10, ParentPID: 1, Comm: "agent", RSSBytes: 500 * mb},
			{PID: 20, ParentPID: 10, OOMScoreAdj: OOMScoreAdjMin},
			{PID: 30, ParentPID: 20, Comm: "tool", RSSBytes: 250 * mb},
		}
		victim, _, ok := SelectVictim(procs, sandboxLimit)
		if !ok {
			t.Fatalf("SelectVictim returned ok=false")
		}
		if victim.PID != 30 {
			t.Fatalf("SelectVictim picked pid=%d (%s), want tool pid=30", victim.PID, victim.Comm)
		}
	})
}

func TestParseCgroupMemStat(t *testing.T) {
	t.Run("cgroup v2 format", func(t *testing.T) {
		raw := []byte("anon 33554432\nfile 268435456\nshmem 104857600\nfile_mapped 106954752\ninactive_file 163577856\nfile_dirty 4194304\nfile_writeback 1048576\n")
		st, err := ParseCgroupMemStat(raw)
		if err != nil {
			t.Fatalf("ParseCgroupMemStat(v2): %v", err)
		}
		if st.AnonBytes != 32*mb || st.FileBytes != 256*mb || st.ShmemBytes != 100*mb ||
			st.FileMappedBytes != 102*mb || !st.HasFileMapped || st.InactiveFileBytes != 156*mb ||
			st.FileDirtyBytes != 5*mb {
			t.Fatalf("unexpected v2 stat: %+v", st)
		}
		// Active file = 256 - 156 = 100 MiB; pinned = shmem(100) + dirty(5) = 105 MiB.
		if got := st.ActiveOrPinnedFileBytes(); got != 105*mb {
			t.Errorf("ActiveOrPinnedFileBytes() = %d, want %d", got, 105*mb)
		}
		if got := st.WorkingSetBytes(); got != 137*mb {
			t.Errorf("WorkingSetBytes() = %d, want %d", got, 137*mb)
		}
	})

	t.Run("cgroup v1 prefers hierarchical total counters", func(t *testing.T) {
		raw := []byte("cache 10485760\nrss 5242880\nmapped_file 2097152\ninactive_file 1048576\nshmem 1048576\ndirty 0\nwriteback 0\ntotal_cache 209715200\ntotal_rss 31457280\ntotal_mapped_file 125829120\ntotal_inactive_file 104857600\ntotal_shmem 52428800\ntotal_dirty 2097152\ntotal_writeback 1048576\n")
		st, err := ParseCgroupMemStat(raw)
		if err != nil {
			t.Fatalf("ParseCgroupMemStat(v1): %v", err)
		}
		if st.AnonBytes != 30*mb || st.FileBytes != 200*mb || st.ShmemBytes != 50*mb ||
			st.FileMappedBytes != 120*mb || !st.HasFileMapped || st.InactiveFileBytes != 100*mb ||
			st.FileDirtyBytes != 3*mb {
			t.Fatalf("unexpected v1 stat: %+v", st)
		}
		if got := st.WorkingSetBytes(); got != 130*mb {
			t.Errorf("WorkingSetBytes() = %d, want %d", got, 130*mb)
		}
	})

	t.Run("malformed file returns error", func(t *testing.T) {
		if _, err := ParseCgroupMemStat([]byte("unrelated 123\n")); err == nil {
			t.Errorf("expected error for missing recognized counters")
		}
	})

	t.Run("readCgroupMemStatFD rereads live updates via pread64", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "memory.stat")
		if err := os.WriteFile(path, []byte("anon 10485760\nfile 20971520\nshmem 20971520\nfile_mapped 20971520\n"), 0644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		f, err := fd.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("fd.Open: %v", err)
		}
		defer f.Close()
		var buf [cgroupMemstatReadBufSize]byte
		st1, err := readCgroupMemStatFD(f.FD(), buf[:])
		if err != nil {
			t.Fatalf("first readCgroupMemStatFD: %v", err)
		}
		if st1.FileBytes != 20*mb {
			t.Fatalf("st1.FileBytes = %d, want %d", st1.FileBytes, 20*mb)
		}
		if err := os.WriteFile(path, []byte("anon 10485760\nfile 268435456\nshmem 20971520\nfile_mapped 268435456\n"), 0644); err != nil {
			t.Fatalf("second WriteFile: %v", err)
		}
		st2, err := readCgroupMemStatFD(f.FD(), buf[:])
		if err != nil {
			t.Fatalf("second readCgroupMemStatFD: %v", err)
		}
		if st2.FileBytes != 256*mb {
			t.Fatalf("st2.FileBytes = %d, want %d", st2.FileBytes, 256*mb)
		}
	})
}

func TestVerifyMappedBytesAndVictimSelectionInflation(t *testing.T) {
	t.Run("sparse 1 GiB Gofer mapping with 1 page touched does not cross threshold", func(t *testing.T) {
		// 1 GiB Gofer translation in Mapped, but host cgroup shows only
		// 20 MiB MemoryFile + 30 MiB Go anon actually resident.
		st := CgroupMemStat{
			AnonBytes:       30 * mb,
			FileBytes:       20*mb + 4096,
			ShmemBytes:      20 * mb,
			FileMappedBytes: 20*mb + 4096,
			HasFileMapped:   true,
		}
		verified := verifyMappedBytes(20*mb, 30*mb, 1*gb, st)
		if verified != 4096 {
			t.Fatalf("verifyMappedBytes = %d, want 4096", verified)
		}
		// Total effective usage (~50 MiB) stays well below both 90% of 1 GiB
		// and the 256 MiB host-pressure fairness floor.
		effectiveUsage := 20*mb + 30*mb + verified
		if effectiveUsage >= 256*mb {
			t.Fatalf("effectiveUsage = %d, want < 256 MiB", effectiveUsage)
		}
	})

	t.Run("buffered inactive_file page cache does not falsely verify untouched mmap", func(t *testing.T) {
		st := CgroupMemStat{
			AnonBytes:         30 * mb,
			FileBytes:         900 * mb, // 20 MiB shmem + 880 MiB clean inactive_file
			ShmemBytes:        20 * mb,
			InactiveFileBytes: 880 * mb,
			FileMappedBytes:   20 * mb,
			HasFileMapped:     true,
		}
		if verified := verifyMappedBytes(20*mb, 30*mb, 1*gb, st); verified != 0 {
			t.Fatalf("verifyMappedBytes = %d, want 0", verified)
		}
	})

	t.Run("genuinely faulted host file mapping is counted", func(t *testing.T) {
		st := CgroupMemStat{
			AnonBytes:       30 * mb,
			FileBytes:       970 * mb, // 20 MiB shmem + 950 MiB active mapped file
			ShmemBytes:      20 * mb,
			FileMappedBytes: 970 * mb,
			HasFileMapped:   true,
		}
		verified := verifyMappedBytes(20*mb, 30*mb, 1*gb, st)
		if verified != 950*mb {
			t.Fatalf("verifyMappedBytes = %d, want %d", verified, 950*mb)
		}
	})

	t.Run("victim selection discounts sparse Gofer mapping inflation", func(t *testing.T) {
		// Reader touched 1 page of a 1 GiB Gofer file (mfRSS=4 MiB, extRSS=1 GiB);
		// Leaker committed 920 MiB anonymous memory (mfRSS=920 MiB, extRSS=0).
		readerRSS := effectiveProcessRSS(4*mb, 1*gb, 1*gb, 4096)
		leakerRSS := effectiveProcessRSS(920*mb, 0, 1*gb, 4096)
		if readerRSS >= 10*mb {
			t.Fatalf("readerRSS = %d, want < 10 MiB after inflation adjustment", readerRSS)
		}
		procs := []ProcessInfo{
			{PID: 10, Comm: "reader", RSSBytes: readerRSS},
			{PID: 20, Comm: "leaker", RSSBytes: leakerRSS},
		}
		victim, _, ok := SelectVictim(procs, 1*gb)
		if !ok || victim.PID != 20 {
			t.Fatalf("SelectVictim = (pid=%d, ok=%v), want leaker pid=20", victim.PID, ok)
		}

		// Conversely, when the 950 MiB file mapping IS genuinely faulted in on
		// the host, the file reader's effective RSS reflects it and is chosen.
		realReaderRSS := effectiveProcessRSS(4*mb, 1*gb, 1*gb, 950*mb)
		smallRSS := effectiveProcessRSS(50*mb, 0, 1*gb, 950*mb)
		procs2 := []ProcessInfo{
			{PID: 10, Comm: "real-reader", RSSBytes: realReaderRSS},
			{PID: 20, Comm: "small-worker", RSSBytes: smallRSS},
		}
		victim2, _, ok2 := SelectVictim(procs2, 1*gb)
		if !ok2 || victim2.PID != 10 {
			t.Fatalf("SelectVictim = (pid=%d, ok=%v), want real-reader pid=10", victim2.PID, ok2)
		}
	})

	t.Run("measureUsage ignores unverified Mapped inflation when cgroup stat FD is nil or shows no file residency", func(t *testing.T) {
		if err := usage.Init(); err != nil {
			t.Fatalf("usage.Init: %v", err)
		}
		memFD, err := memutil.CreateMemFD("oom-measure-test", 0)
		if err != nil {
			t.Fatalf("CreateMemFD: %v", err)
		}
		memFile := os.NewFile(uintptr(memFD), "oom-measure-test")
		mf, err := pgalloc.NewMemoryFile(memFile, pgalloc.MemoryFileOpts{DisableMemoryAccounting: true})
		if err != nil {
			memFile.Close()
			t.Fatalf("NewMemoryFile: %v", err)
		}
		defer mf.Destroy()

		k := &kernel.Kernel{}
		k.SetMemoryFile(mf)

		// Inflate usage.MemoryAccounting.Mapped by 1 GiB without faulting host pages.
		const fakeMapped = 1 * gb
		usage.MemoryAccounting.Inc(fakeMapped, usage.Mapped, 0)
		defer usage.MemoryAccounting.Dec(fakeMapped, usage.Mapped, 0)

		// Without cgroup stat FD, unverified Mapped does not inflate usage.
		oNoFD := New(k, Opts{MemoryLimitBytes: 1 * gb, ThresholdPct: 90})
		uNoFD, err := oNoFD.measureUsage()
		if err != nil {
			t.Fatalf("measureUsage(no FD): %v", err)
		}
		if uNoFD >= 512*mb {
			t.Fatalf("measureUsage(no FD) = %d, want < 512 MiB (unverified Mapped must not inflate)", uNoFD)
		}

		// With cgroup stat showing only committed Go runtime memory, usage stays below threshold.
		oWithStat := New(k, Opts{MemoryLimitBytes: 1 * gb, ThresholdPct: 90})
		oWithStat.measureCgroupStatFn = func() (CgroupMemStat, error) {
			return CgroupMemStat{
				AnonBytes:       32 * mb,
				FileBytes:       4096,
				FileMappedBytes: 4096,
				HasFileMapped:   true,
			}, nil
		}
		uVerified, err := oWithStat.measureUsage()
		if err != nil {
			t.Fatalf("measureUsage(with stat): %v", err)
		}
		if uVerified >= 512*mb {
			t.Fatalf("measureUsage(with sparse stat) = %d, want < 512 MiB", uVerified)
		}
	})
}

func TestHostPressureCooldownRecheckAfterFreshRead(t *testing.T) {
	const hostTotal = 16 * gb

	t.Run("96pct to 92pct inside cooldown does not kill second victim", func(t *testing.T) {
		o := New(nil, Opts{
			HostThresholdPct:    90, // emergency = 95%
			HostMinSandboxBytes: 256 * mb,
			KillCooldown:        200 * time.Millisecond,
		})
		sandboxUsed := uint64(700 * mb)
		hostInfo := makeHostMemInfo(hostTotal, hostTotal*96/100)
		procs := []ProcessInfo{
			{PID: 42, Comm: "hog1", RSSBytes: 400 * mb},
			{PID: 43, Comm: "hog2", RSSBytes: 300 * mb},
		}
		var (
			hostReads int
			killed    []kernel.ThreadID
		)
		o.measureUsageFn = func() (uint64, error) { return sandboxUsed, nil }
		o.measureHostFn = func() (HostMemInfo, error) {
			hostReads++
			return hostInfo, nil
		}
		o.snapshotProcsFn = func() []ProcessInfo {
			out := make([]ProcessInfo, len(procs))
			copy(out, procs)
			return out
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(8000, 0)
		// First kill at 96% (emergency).
		o.step(now)
		if len(killed) != 1 || killed[0] != 42 || hostReads != 1 {
			t.Fatalf("after first kill: killed=%v hostReads=%d, want [42] and 1", killed, hostReads)
		}

		// After 50 ms (inside 200 ms cooldown and 250 ms hostReadInterval),
		// sandbox rises from 700 -> 716 MiB while host falls to 92% (< 95% emergency).
		sandboxUsed = 716 * mb
		hostInfo = makeHostMemInfo(hostTotal, hostTotal*92/100)
		o.step(now.Add(50 * time.Millisecond))
		if hostReads != 2 {
			t.Fatalf("hostReads = %d, want 2 (fresh host re-read before cooldown bypass)", hostReads)
		}
		if len(killed) != 1 {
			t.Fatalf("killed = %v when fresh host sample dropped 96pct->92pct inside cooldown, want only [42]", killed)
		}
	})

	t.Run("96pct to 98pct inside cooldown still allows escalation", func(t *testing.T) {
		o := New(nil, Opts{
			HostThresholdPct:    90, // emergency = 95%
			HostMinSandboxBytes: 256 * mb,
			KillCooldown:        200 * time.Millisecond,
		})
		sandboxUsed := uint64(700 * mb)
		hostInfo := makeHostMemInfo(hostTotal, hostTotal*96/100)
		procs := []ProcessInfo{
			{PID: 42, Comm: "hog1", RSSBytes: 400 * mb},
			{PID: 43, Comm: "hog2", RSSBytes: 300 * mb},
		}
		var (
			hostReads int
			killed    []kernel.ThreadID
		)
		o.measureUsageFn = func() (uint64, error) { return sandboxUsed, nil }
		o.measureHostFn = func() (HostMemInfo, error) {
			hostReads++
			return hostInfo, nil
		}
		o.snapshotProcsFn = func() []ProcessInfo {
			out := make([]ProcessInfo, len(procs))
			copy(out, procs)
			return out
		}
		o.killVictimFn = func(p ProcessInfo) error {
			killed = append(killed, p.PID)
			return nil
		}
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }

		now := time.Unix(8100, 0)
		o.step(now)
		if len(killed) != 1 || killed[0] != 42 {
			t.Fatalf("after first kill: killed=%v, want [42]", killed)
		}

		// After 50 ms inside cooldown, sandbox rises 700 -> 716 MiB and host
		// climbs 96% -> 98% (still emergency and above lastKillHostUsage).
		sandboxUsed = 716 * mb
		hostInfo = makeHostMemInfo(hostTotal, hostTotal*98/100)
		o.step(now.Add(50 * time.Millisecond))
		if hostReads != 2 {
			t.Fatalf("hostReads = %d, want 2", hostReads)
		}
		if len(killed) != 2 || killed[1] != 43 {
			t.Fatalf("killed = %v for 96pct->98pct escalation inside cooldown, want [42 43]", killed)
		}
	})
}

func TestProtectedBetweenSnapshotAndDeliverySkipsKillMetricAndCooldown(t *testing.T) {
	o := New(nil, Opts{
		MemoryLimitBytes: 1000 * mb,
		ThresholdPct:     85,
		KillCooldown:     200 * time.Millisecond,
	})
	var (
		protectedAfterSnapshot bool
		delivered              []kernel.ThreadID
	)
	procs := []ProcessInfo{
		{PID: 10, Comm: "self-protecting", RSSBytes: 600 * mb, OOMScoreAdj: 0},
		{PID: 20, Comm: "other-worker", RSSBytes: 300 * mb, OOMScoreAdj: 0},
	}
	o.measureUsageFn = func() (uint64, error) { return 900 * mb, nil }
	o.snapshotProcsFn = func() []ProcessInfo {
		out := make([]ProcessInfo, len(procs))
		copy(out, procs)
		// Simulate pid 10 writing -1000 to /proc/self/oom_score_adj right
		// after the process snapshot is taken.
		protectedAfterSnapshot = true
		return out
	}
	o.killVictimFn = func(p ProcessInfo) error {
		if p.PID == 10 && protectedAfterSnapshot {
			return kernel.ErrOOMVictimProtected
		}
		delivered = append(delivered, p.PID)
		return nil
	}
	o.tryEvictFn = func() bool { return false }
	o.isPausedFn = func() bool { return false }

	killsBefore := killsMetric.Value()
	now := time.Unix(8200, 0)
	o.step(now)

	if len(delivered) != 0 {
		t.Fatalf("delivered = %v, want no signal sent when victim became protected", delivered)
	}
	if got := killsMetric.Value(); got != killsBefore {
		t.Fatalf("killsMetric changed from %d to %d despite skipped protected victim", killsBefore, got)
	}
	if !o.lastKillTime.IsZero() || len(o.killedVictims) != 0 {
		t.Fatalf("cooldown started despite skipped kill: lastKillTime=%v killedVictims=%v", o.lastKillTime, o.killedVictims)
	}

	// Next step 10 ms later (well within 200 ms cooldown if one had started)
	// reflects pid 10 as protected and immediately kills pid 20.
	procs[0].OOMScoreAdj = OOMScoreAdjMin
	o.step(now.Add(10 * time.Millisecond))
	if len(delivered) != 1 || delivered[0] != 20 {
		t.Fatalf("delivered = %v on immediate follow-up step, want [20] (no stale cooldown)", delivered)
	}
	if got := killsMetric.Value(); got != killsBefore+1 {
		t.Fatalf("killsMetric = %d, want %d", got, killsBefore+1)
	}
}

func TestUpdateMemoryLimitRefreshesThresholdsAndPgallocCallback(t *testing.T) {
	memFD, err := memutil.CreateMemFD("oom-update-limit-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	memFile := os.NewFile(uintptr(memFD), "oom-update-limit-test")
	mf, err := pgalloc.NewMemoryFile(memFile, pgalloc.MemoryFileOpts{DisableMemoryAccounting: true})
	if err != nil {
		memFile.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	defer mf.Destroy()

	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)

	// Start with 2 GiB limit at 90%.
	o := New(k, Opts{
		MemoryLimitBytes: 2 * gb,
		ThresholdPct:     90,
		CheckInterval:    time.Hour, // disable ticker noise so pressureCh drives wakeups
		KillCooldown:     200 * time.Millisecond,
	})
	var (
		currentUsage atomic.Uint64
		killedCount  atomic.Int32
		wakeCh       = make(chan struct{}, 8)
	)
	currentUsage.Store(200 * mb)
	o.measureUsageFn = func() (uint64, error) {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
		return currentUsage.Load(), nil
	}
	o.snapshotProcsFn = func() []ProcessInfo {
		return []ProcessInfo{{PID: 50, Comm: "worker", RSSBytes: 500 * mb}}
	}
	o.killVictimFn = func(ProcessInfo) error {
		killedCount.Add(1)
		return nil
	}
	o.tryEvictFn = func() bool { return false }
	o.isPausedFn = func() bool { return false }

	o.Start()
	defer o.Close()

	// 1. Verify initial 2 GiB @ 90% thresholds.
	wantThresh2G, wantEmerg2G, wantMF2G := ComputeThresholds(2*gb, 90)
	gotLim, gotThresh, gotEmerg, gotMF := o.Thresholds()
	if gotLim != 2*gb || gotThresh != wantThresh2G || gotEmerg != wantEmerg2G || gotMF != wantMF2G {
		t.Fatalf("initial Thresholds() = (%d, %d, %d, %d), want (%d, %d, %d, %d)",
			gotLim, gotThresh, gotEmerg, gotMF, 2*gb, wantThresh2G, wantEmerg2G, wantMF2G)
	}

	// 2. Raise limit 2 GiB -> 4 GiB: usage at 2.0 GiB (above old 1.8 GiB) must NOT kill.
	o.UpdateMemoryLimit(4 * gb)
	wantThresh4G, wantEmerg4G, wantMF4G := ComputeThresholds(4*gb, 90)
	gotLim, gotThresh, gotEmerg, gotMF = o.Thresholds()
	if gotLim != 4*gb || gotThresh != wantThresh4G || gotEmerg != wantEmerg4G || gotMF != wantMF4G {
		t.Fatalf("raised Thresholds() = (%d, %d, %d, %d), want (%d, %d, %d, %d)",
			gotLim, gotThresh, gotEmerg, gotMF, 4*gb, wantThresh4G, wantEmerg4G, wantMF4G)
	}
	o.Stop()
	currentUsage.Store(2 * gb)
	o.step(time.Unix(9000, 0))
	if killedCount.Load() != 0 {
		t.Fatalf("killedCount = %d at 2 GiB under raised 4 GiB limit, want 0", killedCount.Load())
	}

	// 3. Lower limit 4 GiB -> 1 GiB (90% threshold = ~921 MiB): usage at 950 MiB must kill.
	o.UpdateMemoryLimit(1 * gb)
	wantThresh1G, wantEmerg1G, wantMF1G := ComputeThresholds(1*gb, 90)
	gotLim, gotThresh, gotEmerg, gotMF = o.Thresholds()
	if gotLim != 1*gb || gotThresh != wantThresh1G || gotEmerg != wantEmerg1G || gotMF != wantMF1G {
		t.Fatalf("lowered Thresholds() = (%d, %d, %d, %d), want (%d, %d, %d, %d)",
			gotLim, gotThresh, gotEmerg, gotMF, 1*gb, wantThresh1G, wantEmerg1G, wantMF1G)
	}
	currentUsage.Store(950 * mb)
	o.step(time.Unix(9001, 0))
	if killedCount.Load() != 1 {
		t.Fatalf("killedCount = %d at 950 MiB under lowered 1 GiB limit, want 1", killedCount.Load())
	}

	// 4. Verify live UpdateMemoryLimit refreshes the pgalloc.MemoryFile callback
	// threshold: lowering the limit to 64 KiB sets mfTriggerThreshold <= 64 KiB,
	// so allocating 64 KiB in mf must trigger the pressure wakeup immediately.
	currentUsage.Store(0)
	o.Start()
	o.UpdateMemoryLimit(64 * 1024)
	// Drain any wakeup from UpdateMemoryLimit itself.
	time.Sleep(20 * time.Millisecond)
	for {
		select {
		case <-wakeCh:
		default:
			goto drained
		}
	}
drained:
	fr, err := mf.Allocate(64*1024, pgalloc.AllocOpts{Mode: pgalloc.AllocateUncommitted})
	if err != nil {
		t.Fatalf("mf.Allocate failed: %v", err)
	}
	defer mf.DecRef(fr)

	select {
	case <-wakeCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("pgalloc pressure callback did not fire after lowering memory limit to 64 KiB")
	}

	// 5. Removing limit (0) with no host-pressure disables monitoring cleanly.
	o.UpdateMemoryLimit(0)
	if o.Running() {
		t.Fatalf("OOMKiller still running after UpdateMemoryLimit(0) with host-pressure disabled")
	}
}

func TestStepConcurrentUpdateMemoryLimitInvalidatesInFlightKill(t *testing.T) {
	const gb = uint64(1 << 30)

	for _, tc := range []struct {
		name     string
		newLimit uint64
	}{
		{name: "raise_limit_to_4GiB", newLimit: 4 * gb},
		{name: "remove_limit_unlimited", newLimit: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			var killed atomic.Int32

			o := New(nil, Opts{
				MemoryLimitBytes: 2 * gb,
				ThresholdPct:     90, // 1.8 GiB threshold.
			})
			o.measureUsageFn = func() (uint64, error) {
				return 1900 << 20, nil // ~1.86 GiB > 1.8 GiB threshold.
			}
			o.tryEvictFn = func() bool { return false }
			o.isPausedFn = func() bool { return false }
			o.snapshotProcsFn = func() []ProcessInfo {
				close(entered)
				<-release
				return []ProcessInfo{
					{PID: 1, IsGlobalInit: true, RSSBytes: 10 << 20},
					{PID: 42, Comm: "worker", RSSBytes: 1800 << 20},
				}
			}
			o.killVictimFn = func(ProcessInfo) error {
				killed.Add(1)
				return nil
			}

			stepDone := make(chan struct{})
			go func() {
				defer close(stepDone)
				o.step(time.Unix(10000, 0))
			}()

			<-entered
			o.UpdateMemoryLimit(tc.newLimit)
			close(release)
			<-stepDone

			if got := killed.Load(); got != 0 {
				t.Fatalf("killed = %d after concurrent UpdateMemoryLimit(%d), want 0", got, tc.newLimit)
			}
		})
	}

	// Verify UpdateMemoryLimit is synchronized with killVictimFn delivery so
	// an in-flight kill cannot complete after UpdateMemoryLimit returns.
	t.Run("synchronized_with_delivery", func(t *testing.T) {
		killEntered := make(chan struct{})
		killRelease := make(chan struct{})
		updateDone := make(chan struct{})

		o := New(nil, Opts{
			MemoryLimitBytes: 2 * gb,
			ThresholdPct:     90,
		})
		o.measureUsageFn = func() (uint64, error) { return 1900 << 20, nil }
		o.tryEvictFn = func() bool { return false }
		o.isPausedFn = func() bool { return false }
		o.snapshotProcsFn = func() []ProcessInfo {
			return []ProcessInfo{
				{PID: 1, IsGlobalInit: true, RSSBytes: 10 << 20},
				{PID: 42, Comm: "worker", RSSBytes: 1800 << 20},
			}
		}
		o.killVictimFn = func(ProcessInfo) error {
			close(killEntered)
			<-killRelease
			return nil
		}

		stepDone := make(chan struct{})
		go func() {
			defer close(stepDone)
			o.step(time.Unix(10001, 0))
		}()

		<-killEntered
		go func() {
			defer close(updateDone)
			o.UpdateMemoryLimit(4 * gb)
		}()

		select {
		case <-updateDone:
			t.Fatalf("UpdateMemoryLimit returned while in-flight kill delivery was still executing")
		case <-time.After(30 * time.Millisecond):
		}

		close(killRelease)
		<-updateDone
		<-stepDone
	})
}
