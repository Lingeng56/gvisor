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

// Package oomkiller implements an opt-in, in-sentry guest OOM killer that
// detects sandbox memory pressure before the host cgroup OOM killer terminates
// the entire sentry process, and selectively sends SIGKILL to the worst
// offending guest thread group while strictly protecting PID 1 and processes
// with oom_score_adj == -1000.
package oomkiller

import (
	"math"
	"runtime/metrics"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/metric"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sync"
)

const (
	// OOMScoreAdjMin is the minimum valid oom_score_adj value (-1000).
	// Processes with oom_score_adj <= OOMScoreAdjMin are unconditionally exempt
	// from OOM killing, matching Linux's OOM_SCORE_ADJ_MIN.
	OOMScoreAdjMin = -1000

	// OOMScoreAdjMax is the maximum valid oom_score_adj value (1000), matching
	// Linux's OOM_SCORE_ADJ_MAX.
	OOMScoreAdjMax = 1000

	// DefaultCheckInterval is the background polling interval used to detect
	// gradual memory growth and pages committed after allocation.
	DefaultCheckInterval = 50 * time.Millisecond

	// DefaultKillCooldown is the grace window after sending SIGKILL to a victim
	// during which the OOM killer waits for the dying process to release its
	// pages before killing another process, unless memory continues climbing
	// past the emergency threshold.
	DefaultKillCooldown = 200 * time.Millisecond

	// defaultPressureDebounce bounds how often fast-path allocation pressure
	// notifications trigger memory checks under sustained allocation storms.
	defaultPressureDebounce = 5 * time.Millisecond

	// defaultEvictGrace is the short window given to newly-started evictions of
	// evictable caches before killing a victim, provided usage remains below
	// the emergency threshold.
	defaultEvictGrace = 20 * time.Millisecond

	// noVictimLogInterval rate-limits warnings when memory pressure persists
	// with no eligible (non-protected) guest processes to terminate.
	noVictimLogInterval = 5 * time.Second

	// maxPressureMarginBytes caps how far below the kill threshold the
	// MemoryFile fast-path trigger begins waking the OOM killer to account for
	// sentry Go runtime overhead.
	maxPressureMarginBytes = 128 << 20 // 128 MiB
)

var killsMetric = metric.MustCreateNewUint64Metric("/oom_killer/kills", metric.Uint64Metadata{
	Cumulative:  true,
	Description: "Total number of guest thread groups terminated by the in-sentry guest OOM killer.",
})

// Opts configures the in-sentry guest OOM killer.
type Opts struct {
	// MemoryLimitBytes is the effective sandbox memory limit in bytes. If 0,
	// the OOM killer remains inert.
	MemoryLimitBytes uint64

	// ThresholdPct is the percentage of MemoryLimitBytes at which the guest OOM
	// killer activates (valid non-zero values: 50..99). If 0, it is disabled.
	ThresholdPct int

	// CheckInterval is the background polling period. If <= 0,
	// DefaultCheckInterval is used.
	CheckInterval time.Duration

	// KillCooldown is the grace window after killing a victim before killing a
	// second process (unless usage climbs past the emergency threshold). If
	// <= 0, DefaultKillCooldown is used.
	KillCooldown time.Duration
}

// ProcessInfo captures an immutable snapshot of a guest thread group for victim
// scoring and selection.
type ProcessInfo struct {
	// PID is the thread group ID in the root PID namespace.
	PID kernel.ThreadID

	// Comm is the thread group leader's process name, used for diagnostics.
	Comm string

	// RSSBytes is the process's current resident set size in bytes.
	RSSBytes uint64

	// OOMScoreAdj is the process's /proc/<pid>/oom_score_adj value (-1000..1000).
	OOMScoreAdj int32

	// IsGlobalInit is true if this thread group is the root PID namespace init
	// process (PID 1).
	IsGlobalInit bool

	// Exiting is true if all tasks in the thread group are already exiting.
	Exiting bool

	// RecentlyKilled is true if the OOM killer already sent SIGKILL to this
	// thread group within the active kill cooldown window.
	RecentlyKilled bool

	// TG references the live thread group. It may be nil in unit tests.
	TG *kernel.ThreadGroup
}

// ComputeThresholds computes the kill threshold, emergency escalation
// threshold, and MemoryFile fast-path allocation trigger threshold from
// memoryLimitBytes and thresholdPct.
//
// If memoryLimitBytes == 0 or thresholdPct is not in [1, 99], all returned
// values are 0 (disabled).
func ComputeThresholds(memoryLimitBytes uint64, thresholdPct int) (threshold, emergencyThreshold, mfTriggerThreshold uint64) {
	if memoryLimitBytes == 0 || thresholdPct <= 0 || thresholdPct >= 100 {
		return 0, 0, 0
	}
	pct := uint64(thresholdPct)
	// Compute floor(memoryLimitBytes * pct / 100) without uint64 overflow.
	threshold = (memoryLimitBytes/100)*pct + ((memoryLimitBytes%100)*pct)/100
	if threshold == 0 {
		return 0, 0, 0
	}
	// Emergency threshold sits halfway between threshold and memoryLimitBytes.
	emergencyThreshold = threshold + (memoryLimitBytes-threshold)/2
	if emergencyThreshold <= threshold {
		emergencyThreshold = memoryLimitBytes
	}
	// Start waking on MemoryFile allocations slightly before threshold so
	// Sentry Go runtime memory overhead does not delay detection.
	margin := min(threshold/10, maxPressureMarginBytes)
	mfTriggerThreshold = threshold - margin
	if mfTriggerThreshold == 0 {
		mfTriggerThreshold = threshold
	}
	return threshold, emergencyThreshold, mfTriggerThreshold
}

// BadnessScore computes the Linux-compatible OOM badness score for p given
// totalMemBytes. It returns (0, false) if p is ineligible (PID 1 / global init,
// oom_score_adj <= -1000, already exiting, zero RSS, or already killed in the
// active grace window).
//
// For eligible processes, the formula mirrors Linux mm/oom_kill.c:oom_badness:
//
//	points = rssPages + (oomScoreAdj * totalPages) / 1000
//
// clamped to a minimum of 1.
func BadnessScore(p ProcessInfo, totalMemBytes uint64) (int64, bool) {
	// Hard exclusions: never kill PID 1 / global init or OOM_SCORE_ADJ_MIN.
	if p.PID <= 1 || p.IsGlobalInit {
		return 0, false
	}
	if p.OOMScoreAdj <= OOMScoreAdjMin {
		return 0, false
	}
	if p.Exiting || p.RecentlyKilled || p.RSSBytes == 0 {
		return 0, false
	}

	pageSize := uint64(hostarch.PageSize)
	rssPagesU := p.RSSBytes / pageSize
	if rssPagesU == 0 {
		rssPagesU = 1
	}
	const maxRSSPages = math.MaxInt64 / 2
	var rssPages int64
	if rssPagesU > maxRSSPages {
		rssPages = maxRSSPages
	} else {
		rssPages = int64(rssPagesU)
	}

	totalPagesU := totalMemBytes / pageSize
	const maxTotalPages = math.MaxInt64 / 2000
	var totalPages int64
	if totalPagesU > maxTotalPages {
		totalPages = maxTotalPages
	} else {
		totalPages = int64(totalPagesU)
	}

	adj := int64(p.OOMScoreAdj)
	if adj > OOMScoreAdjMax {
		adj = OOMScoreAdjMax
	}

	points := rssPages + (adj*totalPages)/1000
	if points < 1 {
		points = 1
	}
	return points, true
}

// SelectVictim chooses the highest-scoring eligible guest process to terminate.
//
// Ties in badness score are broken deterministically in favor of:
//  1. Higher oom_score_adj (more willing to be killed).
//  2. Higher RSS (larger memory reclaim).
//  3. Higher PID (prefer killing younger child processes over older parents).
func SelectVictim(procs []ProcessInfo, totalMemBytes uint64) (ProcessInfo, int64, bool) {
	var (
		best      ProcessInfo
		bestScore int64
		found     bool
	)
	for _, p := range procs {
		score, ok := BadnessScore(p, totalMemBytes)
		if !ok {
			continue
		}
		if !found || isWorseVictim(p, score, best, bestScore) {
			best = p
			bestScore = score
			found = true
		}
	}
	return best, bestScore, found
}

func isWorseVictim(cand ProcessInfo, candScore int64, best ProcessInfo, bestScore int64) bool {
	if candScore != bestScore {
		return candScore > bestScore
	}
	if cand.OOMScoreAdj != best.OOMScoreAdj {
		return cand.OOMScoreAdj > best.OOMScoreAdj
	}
	if cand.RSSBytes != best.RSSBytes {
		return cand.RSSBytes > best.RSSBytes
	}
	return cand.PID > best.PID
}

// victimKey identifies a recently-killed thread group. Including both TG and PID
// guards against PID reuse in live kernels while still supporting nil TG in
// pure unit tests.
type victimKey struct {
	tg  *kernel.ThreadGroup
	pid kernel.ThreadID
}

// OOMKiller monitors sandbox memory consumption and terminates the worst
// offending eligible guest thread group before the host cgroup OOM killer
// destroys the entire sentry.
type OOMKiller struct {
	// Opts holds the normalized configuration options. Immutable after New.
	Opts

	k                  *kernel.Kernel
	threshold          uint64
	emergencyThreshold uint64
	mfTriggerThreshold uint64
	pressureDebounce   time.Duration
	evictGrace         time.Duration

	// stop carries stop requests to the monitoring loop. Initialized by New and
	// reused across Start/Stop cycles; never closed.
	stop chan struct{}

	// done acknowledges that the monitoring loop has exited and will no longer
	// access monitoring state. Initialized by New and reused; never closed.
	done chan struct{}

	// pressureCh carries non-blocking fast-path wakeups from MemoryFile
	// allocations. Initialized by New and never closed.
	pressureCh chan struct{}

	// The fields below are owned exclusively by the monitoring goroutine while
	// running (synchronized across Start/Stop by mu + stop/done handshake).
	// checklocks does not model goroutine ownership.
	killedVictims     map[victimKey]time.Time
	lastKillTime      time.Time
	lastKillUsage     uint64
	evictWaitUntil    time.Time
	lastNoVictimLog   time.Time
	lastPressureCheck time.Time
	metricsSamples    [2]metrics.Sample

	// Injectable hooks for deterministic unit testing. Immutable after New
	// (tests may override before calling step/Start).
	measureUsageFn  func() (uint64, error)
	snapshotProcsFn func() []ProcessInfo
	killVictimFn    func(ProcessInfo) error
	tryEvictFn      func() bool
	isPausedFn      func() bool

	mu sync.Mutex

	// running is true while the monitoring goroutine is active.
	//
	// +checklocks:mu
	running bool
}

// New creates a new guest OOM killer for k. It does not start monitoring until
// Start is called.
func New(k *kernel.Kernel, opts Opts) *OOMKiller {
	if opts.CheckInterval <= 0 {
		opts.CheckInterval = DefaultCheckInterval
	}
	if opts.KillCooldown <= 0 {
		opts.KillCooldown = DefaultKillCooldown
	}
	threshold, emergencyThreshold, mfTriggerThreshold := ComputeThresholds(opts.MemoryLimitBytes, opts.ThresholdPct)
	o := &OOMKiller{
		Opts:               opts,
		k:                  k,
		threshold:          threshold,
		emergencyThreshold: emergencyThreshold,
		mfTriggerThreshold: mfTriggerThreshold,
		pressureDebounce:   defaultPressureDebounce,
		evictGrace:         defaultEvictGrace,
		stop:               make(chan struct{}),
		done:               make(chan struct{}),
		pressureCh:         make(chan struct{}, 1),
		killedVictims:      make(map[victimKey]time.Time),
		metricsSamples: [2]metrics.Sample{
			{Name: "/memory/classes/total:bytes"},
			{Name: "/memory/classes/heap/released:bytes"},
		},
	}
	o.measureUsageFn = o.measureUsage
	o.snapshotProcsFn = o.snapshotProcesses
	o.killVictimFn = o.killVictim
	o.tryEvictFn = o.tryStartEvictions
	o.isPausedFn = o.isPaused
	return o
}

// Start begins memory pressure monitoring and registers the fast-path
// allocation pressure callback on k.MemoryFile(). Start is idempotent and may
// be called again after Stop (e.g. across checkpoint save/resume).
//
// +checklocksexclude:o.mu
func (o *OOMKiller) Start() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.running {
		return
	}
	if o.threshold == 0 {
		log.Infof("Guest OOM killer disabled (limit=%d bytes, threshold_pct=%d)", o.MemoryLimitBytes, o.ThresholdPct)
		return
	}

	// Drain any stale notification from a previous run.
	select {
	case <-o.pressureCh:
	default:
	}

	if o.k != nil {
		if mf := o.k.MemoryFile(); mf != nil {
			mf.SetPressureCallback(o.mfTriggerThreshold, o.notifyPressure)
		}
	}

	log.Infof("Starting guest OOM killer: limit=%dMB threshold=%dMB (%d%%) emergency=%dMB interval=%v cooldown=%v",
		bytesToMB(o.MemoryLimitBytes), bytesToMB(o.threshold), o.ThresholdPct,
		bytesToMB(o.emergencyThreshold), o.CheckInterval, o.KillCooldown)
	go o.loop() // S/R-SAFE: guest OOM killer is stopped during save and recreated/restarted on restore.
	o.running = true
}

// Stop removes the MemoryFile allocation pressure callback, stops the
// monitoring goroutine, and waits until it exits. Stop is idempotent.
//
// +checklocksexclude:o.mu
func (o *OOMKiller) Stop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.running {
		return
	}
	if o.k != nil {
		if mf := o.k.MemoryFile(); mf != nil {
			mf.SetPressureCallback(0, nil)
		}
	}
	log.Infof("Stopping guest OOM killer")
	o.stop <- struct{}{}
	<-o.done
	o.running = false
	log.Infof("Guest OOM killer stopped")
}

// notifyPressure wakes the monitoring goroutine without blocking or acquiring
// any locks. It is invoked from pgalloc.MemoryFile.Allocate outside all locks.
func (o *OOMKiller) notifyPressure() {
	select {
	case o.pressureCh <- struct{}{}:
	default:
	}
}

func (o *OOMKiller) loop() {
	ticker := time.NewTicker(o.CheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-o.stop:
			o.done <- struct{}{}
			return
		case <-ticker.C:
			o.step(time.Now())
		case <-o.pressureCh:
			o.stepFromPressure(time.Now())
		}
	}
}

func (o *OOMKiller) stepFromPressure(now time.Time) {
	if !o.lastPressureCheck.IsZero() && now.Sub(o.lastPressureCheck) < o.pressureDebounce {
		return
	}
	o.lastPressureCheck = now
	o.step(now)
}

// step executes a single memory pressure check and kills at most one eligible
// victim if memory exceeds the configured threshold.
func (o *OOMKiller) step(now time.Time) {
	if o.threshold == 0 || o.isPausedFn() {
		return
	}

	// Prune expired recently-killed entries so dead ThreadGroups are never
	// pinned in memory.
	for k, killedAt := range o.killedVictims {
		if now.Sub(killedAt) >= o.KillCooldown {
			delete(o.killedVictims, k)
		}
	}

	used, err := o.measureUsageFn()
	if err != nil {
		log.Warningf("Guest OOM killer: failed to measure memory usage: %v", err)
		return
	}
	if used < o.threshold {
		o.evictWaitUntil = time.Time{}
		return
	}

	// Respect cooldown after a recent kill so the dying victim has time to tear
	// down its address space and decommit its pages, unless memory keeps
	// climbing past the emergency threshold.
	inCooldown := !o.lastKillTime.IsZero() && now.Sub(o.lastKillTime) < o.KillCooldown
	emergency := used >= o.emergencyThreshold
	if inCooldown && (!emergency || used <= o.lastKillUsage) {
		return
	}

	// Best-effort eviction of evictable caches before killing. If usage is
	// below the emergency threshold and new evictions were actually kicked off,
	// grant a brief grace window to see if eviction relieves pressure.
	if emergency {
		_ = o.tryEvictFn()
		o.evictWaitUntil = time.Time{}
	} else {
		if o.evictWaitUntil.IsZero() {
			if o.tryEvictFn() {
				o.evictWaitUntil = now.Add(o.evictGrace)
				return
			}
		} else if now.Before(o.evictWaitUntil) {
			return
		} else {
			o.evictWaitUntil = time.Time{}
		}
	}

	procs := o.snapshotProcsFn()
	for i := range procs {
		if _, ok := o.killedVictims[victimKey{tg: procs[i].TG, pid: procs[i].PID}]; ok {
			procs[i].RecentlyKilled = true
		}
	}

	victim, score, ok := SelectVictim(procs, o.MemoryLimitBytes)
	if !ok {
		if o.lastNoVictimLog.IsZero() || now.Sub(o.lastNoVictimLog) >= noVictimLogInterval {
			log.Warningf("Guest OOM killer: memory pressure with no eligible victim (used=%dMB threshold=%dMB limit=%dMB)",
				bytesToMB(used), bytesToMB(o.threshold), bytesToMB(o.MemoryLimitBytes))
			o.lastNoVictimLog = now
		}
		return
	}

	// Re-check pause state right before mutating task signal state.
	if o.isPausedFn() {
		return
	}

	if err := o.killVictimFn(victim); err != nil {
		log.Debugf("Guest OOM killer: failed to SIGKILL pid=%d comm=%q: %v", victim.PID, victim.Comm, err)
		return
	}

	killsMetric.Increment()
	o.lastKillTime = now
	o.lastKillUsage = used
	o.evictWaitUntil = time.Time{}
	o.killedVictims[victimKey{tg: victim.TG, pid: victim.PID}] = now
	log.Warningf("Guest OOM killer: killed pid=%d comm=%q rss=%dMB oom_score_adj=%d score=%d (used=%dMB threshold=%dMB limit=%dMB)",
		victim.PID, victim.Comm, bytesToMB(victim.RSSBytes), victim.OOMScoreAdj, score,
		bytesToMB(used), bytesToMB(o.threshold), bytesToMB(o.MemoryLimitBytes))
}

func (o *OOMKiller) isPaused() bool {
	return o.k != nil && o.k.IsPaused()
}

func (o *OOMKiller) tryStartEvictions() bool {
	if o.k == nil {
		return false
	}
	if mf := o.k.MemoryFile(); mf != nil {
		return mf.TryStartEvictions()
	}
	return false
}

func (o *OOMKiller) killVictim(v ProcessInfo) error {
	if o.k == nil || v.TG == nil {
		return nil
	}
	return o.k.SendExternalSignalThreadGroup(v.TG, kernel.SignalInfoPriv(linux.SIGKILL))
}

// measureUsage returns the estimated total host-resident memory for the sandbox
// by summing:
//  1. Committed MemoryFile backing bytes (shmem st_blocks * 512).
//  2. Host-mapped file bytes tracked in usage.MemoryAccounting.Mapped.
//  3. Sentry Go runtime resident memory (total mapped minus released to OS),
//     which is disjoint from MemoryFile and Mapped host mmaps.
func (o *OOMKiller) measureUsage() (uint64, error) {
	if o.k == nil {
		return 0, nil
	}
	mf := o.k.MemoryFile()
	if mf == nil {
		return 0, nil
	}
	mfBytes, err := mf.TotalUsage()
	if err != nil {
		return 0, err
	}
	snapshot, _ := usage.MemoryAccounting.Copy()
	goBytes := o.goRuntimeMemoryBytes()
	return mfBytes + snapshot.Mapped + goBytes, nil
}

func (o *OOMKiller) goRuntimeMemoryBytes() uint64 {
	metrics.Read(o.metricsSamples[:])
	if o.metricsSamples[0].Value.Kind() != metrics.KindUint64 || o.metricsSamples[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	total := o.metricsSamples[0].Value.Uint64()
	released := o.metricsSamples[1].Value.Uint64()
	if total <= released {
		return 0
	}
	return total - released
}

func (o *OOMKiller) snapshotProcesses() []ProcessInfo {
	if o.k == nil {
		return nil
	}
	rootPIDNS := o.k.TaskSet().Root
	globalInit := o.k.GlobalInit()
	ctx := o.k.SupervisorContext()
	tgs := rootPIDNS.ThreadGroups()
	procs := make([]ProcessInfo, 0, len(tgs))
	for _, tg := range tgs {
		pid := rootPIDNS.IDOfThreadGroup(tg)
		if pid <= 0 {
			continue
		}
		isGlobalInit := pid == 1 || (globalInit != nil && tg == globalInit)
		leader := tg.Leader()
		if leader == nil {
			continue
		}
		oomScoreAdj := leader.OOMScoreAdj()
		// Avoid locking Task.mu or MemoryManager.activeMu on unconditionally
		// protected or already-exiting thread groups.
		if isGlobalInit || oomScoreAdj <= OOMScoreAdjMin {
			continue
		}
		if !tg.HasNonExitingTasks() {
			continue
		}
		m := getThreadGroupMM(tg, leader)
		if m == nil {
			continue
		}
		rss := m.ResidentSetSize()
		m.DecUsers(ctx)
		if rss == 0 {
			continue
		}
		procs = append(procs, ProcessInfo{
			PID:          pid,
			Comm:         leader.Name(),
			RSSBytes:     rss,
			OOMScoreAdj:  oomScoreAdj,
			IsGlobalInit: isGlobalInit,
			TG:           tg,
		})
	}
	return procs
}

// getThreadGroupMM returns an active MemoryManager belonging to tg with its
// users count incremented, or nil if no live MM exists. The caller must call
// DecUsers(ctx) on a non-nil result.
//
// +checklocksexclude:leader.mu
func getThreadGroupMM(tg *kernel.ThreadGroup, leader *kernel.Task) *mm.MemoryManager {
	if m := getTaskMM(leader); m != nil {
		return m
	}
	// If the leader thread exited (e.g., via pthread_exit) while sibling
	// threads continue running, locate a non-exiting sibling task first, then
	// inspect its MM after releasing TaskSet.mu.
	var activeTask *kernel.Task
	tg.ForEachTask(func(t *kernel.Task) bool {
		if t != leader && t.ExitState() == kernel.TaskExitNone {
			activeTask = t
			return false
		}
		return true
	})
	if activeTask == nil {
		return nil
	}
	return getTaskMM(activeTask)
}

// getTaskMM returns t's MemoryManager with its users count incremented, or nil
// if t has no live MemoryManager.
//
// +checklocksexclude:t.mu
func getTaskMM(t *kernel.Task) *mm.MemoryManager {
	if t == nil {
		return nil
	}
	var m *mm.MemoryManager
	t.WithMuLocked(func(t *kernel.Task) {
		m = t.MemoryManager()
	})
	if m == nil || !m.IncUsers() {
		return nil
	}
	return m
}

func bytesToMB(b uint64) uint64 {
	return b >> 20
}
