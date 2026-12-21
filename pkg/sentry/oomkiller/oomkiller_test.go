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
	"math"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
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
