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
// detects sandbox or host memory pressure before the host OOM killer terminates
// the entire sentry process, and selectively sends SIGKILL to the worst
// offending guest thread group while strictly protecting PID 1 and processes
// with oom_score_adj == -1000.
package oomkiller

import (
	"math"
	"runtime/metrics"
	"time"

	"gvisor.dev/gvisor/pkg/fd"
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
	// gradual memory growth and pages committed after allocation when
	// sandbox-limit protection is enabled.
	DefaultCheckInterval = 50 * time.Millisecond

	// DefaultHostCheckInterval is the background polling interval used when
	// only host-level OOM protection is enabled (ThresholdPct == 0).
	DefaultHostCheckInterval = time.Second

	// DefaultHostMinSandboxBytes is the default minimum sandbox memory usage
	// required before host memory pressure can trigger a kill in this sandbox.
	DefaultHostMinSandboxBytes = 256 << 20 // 256 MiB

	// DefaultKillCooldown is the base grace window after sending SIGKILL to a
	// victim during which the OOM killer waits for the dying process to release
	// its pages before killing another process, unless memory continues climbing
	// past the emergency threshold. Large victims (> 1 GiB) automatically extend
	// this grace proportionally via reclaimGracePerGiB up to maxKillReclaimGrace
	// because MemoryFile page decommit of multi-GiB address spaces takes longer
	// than 200ms.
	DefaultKillCooldown = 200 * time.Millisecond

	// reclaimGracePerGiB scales post-kill teardown grace for multi-GiB victims
	// (> 1 GiB) so exiting large processes can finish releasing MemoryFile pages
	// without causing collateral kills of small surviving daemons.
	reclaimGracePerGiB = 150 * time.Millisecond

	// maxKillReclaimGrace caps proportional post-kill reclaim grace.
	maxKillReclaimGrace = 5 * time.Second

	// largeVictimReclaimThreshold is the minimum victim RSS above which
	// proportional teardown grace applies beyond KillCooldown.
	largeVictimReclaimThreshold = 1 << 30 // 1 GiB

	// defaultPressureDebounce bounds how often fast-path allocation pressure
	// notifications trigger memory checks under sustained allocation storms.
	defaultPressureDebounce = 5 * time.Millisecond

	// defaultHostReadInterval bounds how often host /proc/meminfo is read via
	// pread64 during steady-state polling and rapid allocation bursts.
	defaultHostReadInterval = 250 * time.Millisecond

	// defaultHostAllocNotifyStep is the net MemoryFile allocation growth step
	// above HostMinSandboxBytes that wakes the OOM killer to check host
	// memory pressure promptly during rapid allocations.
	defaultHostAllocNotifyStep = 16 << 20 // 16 MiB

	// defaultEvictGrace is the short window given to newly-started evictions of
	// evictable caches before killing a victim, provided usage remains below
	// the emergency threshold.
	defaultEvictGrace = 20 * time.Millisecond

	// noVictimLogInterval rate-limits warnings when memory pressure persists
	// with no eligible (non-protected) guest processes to terminate, or when
	// host /proc/meminfo reads fail repeatedly.
	noVictimLogInterval = 5 * time.Second

	// maxPressureMarginBytes caps how far below the kill threshold the
	// MemoryFile fast-path trigger begins waking the OOM killer to account for
	// sentry Go runtime overhead.
	maxPressureMarginBytes = 128 << 20 // 128 MiB

	// meminfoReadBufSize is the reusable buffer size for pread64 on host
	// /proc/meminfo.
	meminfoReadBufSize = 4096
)

var (
	killsMetric = metric.MustCreateNewUint64Metric("/oom_killer/kills", metric.Uint64Metadata{
		Cumulative:  true,
		Description: "Total number of guest thread groups terminated by the in-sentry guest OOM killer.",
	})
	hostKillsMetric = metric.MustCreateNewUint64Metric("/oom_killer/host_pressure_kills", metric.Uint64Metadata{
		Cumulative:  true,
		Description: "Total number of guest thread groups terminated by the in-sentry guest OOM killer due to host memory pressure.",
	})
)

// pressureTrigger identifies why a guest OOM kill was triggered.
type pressureTrigger uint8

const (
	triggerNone pressureTrigger = iota
	triggerSandboxLimit
	triggerHostPressure
)

func (t pressureTrigger) String() string {
	switch t {
	case triggerSandboxLimit:
		return "sandbox_limit"
	case triggerHostPressure:
		return "host_pressure"
	default:
		return "none"
	}
}

// Opts configures the in-sentry guest OOM killer.
type Opts struct {
	// MemoryLimitBytes is the effective sandbox memory limit in bytes. If 0,
	// sandbox-limit monitoring remains inert (host-pressure monitoring may
	// still be active if HostThresholdPct > 0).
	MemoryLimitBytes uint64

	// ThresholdPct is the percentage of MemoryLimitBytes at which the guest OOM
	// killer activates (valid non-zero values: 50..99). If 0, sandbox-limit
	// monitoring is disabled.
	ThresholdPct int

	// HostThresholdPct is the percentage of host RAM usage
	// ((MemTotal - MemAvailable) * 100 / MemTotal) at which the guest OOM
	// killer activates to protect an overcommitted host (valid non-zero values:
	// 50..99). If 0, host-pressure monitoring is disabled.
	HostThresholdPct int

	// HostMinSandboxBytes is the multi-sandbox fairness floor: when host memory
	// pressure exceeds HostThresholdPct, this sandbox only considers killing a
	// guest process if this sandbox's own memory usage is at least
	// HostMinSandboxBytes. A value of 0 disables the floor.
	HostMinSandboxBytes uint64

	// HostMeminfoFD is a pre-opened read-only FD for host /proc/meminfo used
	// when HostThresholdPct > 0. OOMKiller takes ownership of HostMeminfoFD and
	// closes it in Close(). If nil, host memory reads are inactive unless a
	// test injects measureHostFn.
	HostMeminfoFD *fd.FD

	// CgroupMemstatFD is an optional pre-opened read-only FD for the sandbox's
	// host cgroup memory.stat file (cgroup v1 or v2) used to verify that
	// usage.MemoryAccounting.Mapped reflects actual host-resident mapped pages
	// rather than sparse direct host-FD Gofer translations. OOMKiller takes
	// ownership of CgroupMemstatFD and closes it in Close(). If nil, unverified
	// Mapped bytes are not added to committed MemoryFile + Go runtime usage
	// unless a test injects measureCgroupStatFn.
	CgroupMemstatFD *fd.FD

	// CheckInterval is the background polling period. If <= 0,
	// DefaultCheckInterval is used when sandbox-limit monitoring is enabled, or
	// DefaultHostCheckInterval when only host-pressure monitoring is enabled.
	CheckInterval time.Duration

	// KillCooldown is the grace window after killing a victim before killing a
	// second process (unless pressure climbs past the emergency threshold). If
	// <= 0, DefaultKillCooldown is used.
	KillCooldown time.Duration
}

// ProcessInfo captures an immutable snapshot of a guest thread group for victim
// scoring and selection.
type ProcessInfo struct {
	// PID is the thread group ID in the root PID namespace.
	PID kernel.ThreadID

	// ParentPID is the parent thread group's ID in the root PID namespace, or 0
	// if unknown / global init.
	ParentPID kernel.ThreadID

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
// Ancestor protection: when an eligible process has one or more eligible
// descendants in the process tree (e.g. an execd supervisor, shell launcher, or
// agent harness supervising tool subprocesses), descendants are strictly
// preferred over their ancestors unless the ancestor itself accounts for at
// least half of totalMemBytes (preventing a leaking parent with a tiny idle
// child from escaping termination).
//
// Within the same tier, ties in badness score are broken deterministically in
// favor of:
//  1. Higher oom_score_adj (more willing to be killed).
//  2. Higher RSS (larger memory reclaim).
//  3. Higher PID (prefer killing younger child processes over older parents).
func SelectVictim(procs []ProcessInfo, totalMemBytes uint64) (ProcessInfo, int64, bool) {
	parentByPID := make(map[kernel.ThreadID]kernel.ThreadID, len(procs))
	for _, p := range procs {
		if p.PID > 0 && p.ParentPID > 0 {
			parentByPID[p.PID] = p.ParentPID
		}
	}

	type scoredProc struct {
		proc  ProcessInfo
		score int64
	}
	eligible := make([]scoredProc, 0, len(procs))
	for _, p := range procs {
		score, ok := BadnessScore(p, totalMemBytes)
		if !ok {
			continue
		}
		eligible = append(eligible, scoredProc{proc: p, score: score})
	}
	if len(eligible) == 0 {
		return ProcessInfo{}, 0, false
	}

	hasEligibleDescendant := make(map[kernel.ThreadID]bool, len(eligible))
	maxHops := len(procs) + 1
	for _, sp := range eligible {
		cur := sp.proc.ParentPID
		for hops := 0; cur > 1 && hops < maxHops; hops++ {
			if hasEligibleDescendant[cur] {
				break
			}
			hasEligibleDescendant[cur] = true
			next, ok := parentByPID[cur]
			if !ok || next == cur {
				break
			}
			cur = next
		}
	}

	var (
		best          ProcessInfo
		bestScore     int64
		found         bool
		fallback      ProcessInfo
		fallbackScore int64
		foundFallback bool
	)
	for _, sp := range eligible {
		p, score := sp.proc, sp.score
		if !foundFallback || isWorseVictim(p, score, fallback, fallbackScore) {
			fallback = p
			fallbackScore = score
			foundFallback = true
		}
		demoteAncestor := hasEligibleDescendant[p.PID] && (totalMemBytes == 0 || p.RSSBytes < totalMemBytes/2)
		if demoteAncestor {
			continue
		}
		if !found || isWorseVictim(p, score, best, bestScore) {
			best = p
			bestScore = score
			found = true
		}
	}
	if found {
		return best, bestScore, true
	}
	return fallback, fallbackScore, foundFallback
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

// OOMKiller monitors sandbox and optional host memory consumption and
// terminates the worst offending eligible guest thread group before the host
// OOM killer destroys the entire sentry.
type OOMKiller struct {
	// Opts holds the normalized configuration options. Immutable after New
	// (except HostMeminfoFD/CgroupMemstatFD ownership which is managed below,
	// and CheckInterval which is synchronized across Start/Stop/UpdateMemoryLimit
	// by mu + stop/done handshake).
	Opts

	k                   *kernel.Kernel
	hostThresholdPct    int
	customCheckInterval bool
	pressureDebounce    time.Duration
	hostReadInterval    time.Duration
	hostAllocNotifyStep uint64
	evictGrace          time.Duration

	// cfgMu protects dynamic sandbox-limit thresholds refreshed by
	// UpdateMemoryLimit while step() runs concurrently. Lock order: mu -> cfgMu.
	cfgMu sync.Mutex

	// +checklocks:cfgMu
	memoryLimitBytes uint64
	// +checklocks:cfgMu
	threshold uint64
	// +checklocks:cfgMu
	emergencyThreshold uint64
	// +checklocks:cfgMu
	mfTriggerThreshold uint64
	// +checklocks:cfgMu
	limitGen uint64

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
	// running (synchronized across Start/Stop/Close/Release*FD by mu + stop/done
	// handshake). checklocks does not model goroutine ownership.
	hostMeminfoFD        *fd.FD
	meminfoBuf           [meminfoReadBufSize]byte
	cgroupMemstatFD      *fd.FD
	cgroupMemstatBuf     [cgroupMemstatReadBufSize]byte
	lastRawMapped        uint64
	lastVerifiedMapped   uint64
	killedVictims        map[victimKey]time.Time
	lastKillTime         time.Time
	lastKillCooldown     time.Duration
	lastKillUsage        uint64
	lastKillVictimRSS    uint64
	lastKillTrigger      pressureTrigger
	lastKillHostUsage    uint64
	evictWaitUntil       time.Time
	lastNoVictimLog      time.Time
	lastHostErrLog       time.Time
	lastCgroupStatErrLog time.Time
	lastPressureCheck    time.Time
	lastHostRead         time.Time
	cachedHostInfo       HostMemInfo
	metricsSamples       [2]metrics.Sample

	// Injectable hooks for deterministic unit testing. Immutable after New
	// (tests may override before calling step/Start; Close/Release*FD clear
	// FD-backed hooks after stopping the monitoring goroutine).
	measureUsageFn      func() (uint64, error)
	measureHostFn       func() (HostMemInfo, error)
	measureCgroupStatFn func() (CgroupMemStat, error)
	snapshotProcsFn     func() []ProcessInfo
	killVictimFn        func(ProcessInfo) error
	tryEvictFn          func() bool
	isPausedFn          func() bool

	mu sync.Mutex

	// running is true while the monitoring goroutine is active.
	//
	// +checklocks:mu
	running bool

	// closed is true once Close has been called, preventing subsequent Start
	// or UpdateMemoryLimit calls from starting the monitoring goroutine again.
	//
	// +checklocks:mu
	closed bool
}

// New creates a new guest OOM killer for k. It does not start monitoring until
// Start is called. If opts.HostMeminfoFD or opts.CgroupMemstatFD are non-nil,
// OOMKiller takes ownership of them and closes them when Close is called.
func New(k *kernel.Kernel, opts Opts) *OOMKiller {
	threshold, emergencyThreshold, mfTriggerThreshold := ComputeThresholds(opts.MemoryLimitBytes, opts.ThresholdPct)
	hostThresholdPct := 0
	if opts.HostThresholdPct > 0 && opts.HostThresholdPct < 100 {
		hostThresholdPct = opts.HostThresholdPct
	}
	customCheckInterval := opts.CheckInterval > 0
	if !customCheckInterval {
		if threshold == 0 && hostThresholdPct > 0 {
			opts.CheckInterval = DefaultHostCheckInterval
		} else {
			opts.CheckInterval = DefaultCheckInterval
		}
	}
	if opts.KillCooldown <= 0 {
		opts.KillCooldown = DefaultKillCooldown
	}
	hostMeminfoFD := opts.HostMeminfoFD
	opts.HostMeminfoFD = nil
	cgroupMemstatFD := opts.CgroupMemstatFD
	opts.CgroupMemstatFD = nil
	o := &OOMKiller{
		Opts:                opts,
		k:                   k,
		memoryLimitBytes:    opts.MemoryLimitBytes,
		threshold:           threshold,
		emergencyThreshold:  emergencyThreshold,
		mfTriggerThreshold:  mfTriggerThreshold,
		hostThresholdPct:    hostThresholdPct,
		customCheckInterval: customCheckInterval,
		pressureDebounce:    defaultPressureDebounce,
		hostReadInterval:    defaultHostReadInterval,
		hostAllocNotifyStep: defaultHostAllocNotifyStep,
		evictGrace:          defaultEvictGrace,
		stop:                make(chan struct{}),
		done:                make(chan struct{}),
		pressureCh:          make(chan struct{}, 1),
		hostMeminfoFD:       hostMeminfoFD,
		cgroupMemstatFD:     cgroupMemstatFD,
		killedVictims:       make(map[victimKey]time.Time),
		metricsSamples: [2]metrics.Sample{
			{Name: "/memory/classes/total:bytes"},
			{Name: "/memory/classes/heap/released:bytes"},
		},
	}
	o.measureUsageFn = o.measureUsage
	if hostMeminfoFD != nil {
		o.measureHostFn = o.measureHostMemInfo
	}
	if cgroupMemstatFD != nil {
		o.measureCgroupStatFn = o.measureCgroupMemStat
	}
	o.snapshotProcsFn = o.snapshotProcesses
	o.killVictimFn = o.killVictim
	o.tryEvictFn = o.tryStartEvictions
	o.isPausedFn = o.isPaused
	return o
}

func (o *OOMKiller) hostEnabled() bool {
	return o.hostThresholdPct > 0 && o.measureHostFn != nil
}

// Thresholds returns the current sandbox memory limit, kill threshold,
// emergency escalation threshold, and MemoryFile fast-path notification
// threshold.
//
// +checklocksexclude:o.cfgMu
func (o *OOMKiller) Thresholds() (limitBytes, threshold, emergencyThreshold, mfTriggerThreshold uint64) {
	limitBytes, threshold, emergencyThreshold, mfTriggerThreshold, _ = o.thresholdsWithGen()
	return limitBytes, threshold, emergencyThreshold, mfTriggerThreshold
}

// +checklocksexclude:o.cfgMu
func (o *OOMKiller) thresholdsWithGen() (limitBytes, threshold, emergencyThreshold, mfTriggerThreshold, limitGen uint64) {
	o.cfgMu.Lock()
	defer o.cfgMu.Unlock()
	return o.memoryLimitBytes, o.threshold, o.emergencyThreshold, o.mfTriggerThreshold, o.limitGen
}

// Running reports whether the monitoring goroutine is currently active.
//
// +checklocksexclude:o.mu
func (o *OOMKiller) Running() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.running
}

// +checklocks:o.mu
func (o *OOMKiller) applyPressureCallbacksLocked(mfTriggerThreshold uint64) {
	if o.k == nil {
		return
	}
	mf := o.k.MemoryFile()
	if mf == nil {
		return
	}
	var growthFloor, growthStep uint64
	if o.hostEnabled() {
		growthFloor = o.HostMinSandboxBytes
		growthStep = o.hostAllocNotifyStep
	}
	mf.SetPressureCallbacks(mfTriggerThreshold, growthFloor, growthStep, o.notifyPressure)
}

// Start begins memory pressure monitoring and registers the fast-path
// allocation pressure callback on k.MemoryFile(). Start is idempotent and may
// be called again after Stop (e.g. across checkpoint save/resume).
//
// +checklocksexclude:o.mu
// +checklocksexclude:o.cfgMu
func (o *OOMKiller) Start() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.startLocked()
}

// +checklocks:o.mu
// +checklocksexclude:o.cfgMu
func (o *OOMKiller) startLocked() {
	if o.running || o.closed {
		return
	}
	limitBytes, threshold, emergencyThreshold, mfTriggerThreshold := o.Thresholds()
	if threshold == 0 && !o.hostEnabled() {
		log.Infof("Guest OOM killer disabled (limit=%d bytes, threshold_pct=%d, host_threshold_pct=%d)",
			limitBytes, o.ThresholdPct, o.HostThresholdPct)
		return
	}

	// Drain any stale notification from a previous run.
	select {
	case <-o.pressureCh:
	default:
	}

	o.applyPressureCallbacksLocked(mfTriggerThreshold)

	log.Infof("Starting guest OOM killer: limit=%dMB threshold=%dMB (%d%%) emergency=%dMB host_threshold=%d%% host_min_sandbox=%dMB interval=%v cooldown=%v",
		bytesToMB(limitBytes), bytesToMB(threshold), o.ThresholdPct,
		bytesToMB(emergencyThreshold), o.hostThresholdPct, bytesToMB(o.HostMinSandboxBytes),
		o.CheckInterval, o.KillCooldown)
	go o.loop() // S/R-SAFE: guest OOM killer is stopped during save and recreated/restarted on restore.
	o.running = true
}

// UpdateMemoryLimit updates the sandbox's effective finite memory limit
// (0 means unlimited) and atomically refreshes the kill, emergency, and
// MemoryFile fast-path notification thresholds.
//
// +checklocksexclude:o.mu
// +checklocksexclude:o.cfgMu
func (o *OOMKiller) UpdateMemoryLimit(limitBytes uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return
	}

	threshold, emergencyThreshold, mfTriggerThreshold := ComputeThresholds(limitBytes, o.ThresholdPct)
	o.cfgMu.Lock()
	o.memoryLimitBytes = limitBytes
	o.threshold = threshold
	o.emergencyThreshold = emergencyThreshold
	o.mfTriggerThreshold = mfTriggerThreshold
	o.limitGen++
	o.cfgMu.Unlock()

	desiredInterval := o.CheckInterval
	if !o.customCheckInterval {
		if threshold == 0 && o.hostEnabled() {
			desiredInterval = DefaultHostCheckInterval
		} else {
			desiredInterval = DefaultCheckInterval
		}
	}

	log.Infof("Updated guest OOM killer memory limit: limit=%dMB threshold=%dMB (%d%%) emergency=%dMB mf_trigger=%dMB",
		bytesToMB(limitBytes), bytesToMB(threshold), o.ThresholdPct,
		bytesToMB(emergencyThreshold), bytesToMB(mfTriggerThreshold))

	if !o.running {
		o.CheckInterval = desiredInterval
		return
	}

	if threshold == 0 && !o.hostEnabled() {
		o.stopLocked()
		o.CheckInterval = desiredInterval
		return
	}

	if desiredInterval != o.CheckInterval {
		o.stopLocked()
		o.CheckInterval = desiredInterval
		o.startLocked()
		return
	}

	o.applyPressureCallbacksLocked(mfTriggerThreshold)
	if threshold > 0 || o.hostEnabled() {
		o.notifyPressure()
	}
}

// Stop removes the MemoryFile allocation pressure callback, stops the
// monitoring goroutine, and waits until it exits. Stop is idempotent and
// preserves any owned FDs so Start may be called again (e.g. after a
// save-with-resume checkpoint). Call Close to release owned FDs on permanent
// teardown.
//
// +checklocksexclude:o.mu
func (o *OOMKiller) Stop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopLocked()
}

// Close stops monitoring (if running) and closes any owned host /proc/meminfo
// and cgroup memory.stat FDs. Close is idempotent.
//
// +checklocksexclude:o.mu
func (o *OOMKiller) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	o.stopLocked()
	if o.hostMeminfoFD != nil {
		_ = o.hostMeminfoFD.Close()
		o.hostMeminfoFD = nil
		o.measureHostFn = nil
	}
	if o.cgroupMemstatFD != nil {
		_ = o.cgroupMemstatFD.Close()
		o.cgroupMemstatFD = nil
		o.measureCgroupStatFn = nil
	}
}

// ReleaseHostMeminfoFD stops monitoring (if running) and transfers ownership
// of the pre-opened host /proc/meminfo FD back to the caller. This is used
// during checkpoint restore to carry the FD across kernel replacement after
// seccomp filters have been installed.
//
// +checklocksexclude:o.mu
func (o *OOMKiller) ReleaseHostMeminfoFD() *fd.FD {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopLocked()
	f := o.hostMeminfoFD
	o.hostMeminfoFD = nil
	o.measureHostFn = nil
	return f
}

// ReleaseCgroupMemstatFD stops monitoring (if running) and transfers ownership
// of the pre-opened host cgroup memory.stat FD back to the caller. This is
// used during checkpoint restore to carry the FD across kernel replacement
// after seccomp filters have been installed.
//
// +checklocksexclude:o.mu
func (o *OOMKiller) ReleaseCgroupMemstatFD() *fd.FD {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopLocked()
	f := o.cgroupMemstatFD
	o.cgroupMemstatFD = nil
	o.measureCgroupStatFn = nil
	return f
}

// +checklocks:o.mu
func (o *OOMKiller) stopLocked() {
	if !o.running {
		return
	}
	if o.k != nil {
		if mf := o.k.MemoryFile(); mf != nil {
			mf.SetPressureCallbacks(0, 0, 0, nil)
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

	var (
		graceTimer *time.Timer
		graceCh    <-chan time.Time
	)
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()
	armGrace := func() {
		if o.evictWaitUntil.IsZero() || o.CheckInterval <= o.evictGrace {
			graceCh = nil
			return
		}
		d := time.Until(o.evictWaitUntil)
		if d <= 0 {
			d = time.Millisecond
		}
		if graceTimer == nil {
			graceTimer = time.NewTimer(d)
		} else {
			if !graceTimer.Stop() {
				select {
				case <-graceTimer.C:
				default:
				}
			}
			graceTimer.Reset(d)
		}
		graceCh = graceTimer.C
	}

	for {
		select {
		case <-o.stop:
			o.done <- struct{}{}
			return
		case <-ticker.C:
			o.step(time.Now())
			armGrace()
		case <-graceCh:
			graceCh = nil
			o.step(time.Now())
			armGrace()
		case <-o.pressureCh:
			o.stepFromPressure(time.Now())
			armGrace()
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

// sampleHostMemInfo returns host memory usage, rate-limiting reads to
// hostReadInterval unless forceFresh is true. The boolean result reports
// whether the returned snapshot was served from the rate-limit cache.
func (o *OOMKiller) sampleHostMemInfo(now time.Time, forceFresh bool) (HostMemInfo, bool, error) {
	if !forceFresh && !o.lastHostRead.IsZero() {
		age := now.Sub(o.lastHostRead)
		if age >= 0 && age < o.hostReadInterval {
			return o.cachedHostInfo, true, nil
		}
	}
	info, err := o.measureHostFn()
	if err != nil {
		return HostMemInfo{}, false, err
	}
	o.cachedHostInfo = info
	o.lastHostRead = now
	return info, false, nil
}

func (o *OOMKiller) shouldEscalateInCooldown(trigger pressureTrigger, emergency bool, used uint64, hostInfo HostMemInfo) bool {
	if !emergency {
		return false
	}
	switch trigger {
	case triggerSandboxLimit:
		return used > o.lastKillUsage
	case triggerHostPressure:
		return o.lastKillTrigger != triggerHostPressure || used > o.lastKillUsage || hostInfo.UsedBytes > o.lastKillHostUsage
	default:
		return false
	}
}

// step executes a single memory pressure check and kills at most one eligible
// victim if sandbox or host memory exceeds the configured threshold.
//
// +checklocksexclude:o.cfgMu
func (o *OOMKiller) step(now time.Time) {
	limitBytes, threshold, emergencyThreshold, _, startLimitGen := o.thresholdsWithGen()
	if (threshold == 0 && !o.hostEnabled()) || o.isPausedFn() {
		return
	}

	// Prune expired recently-killed entries so dead ThreadGroups are never
	// pinned in memory.
	activeCooldown := o.lastKillCooldown
	if activeCooldown < o.KillCooldown {
		activeCooldown = o.KillCooldown
	}
	for k, killedAt := range o.killedVictims {
		if now.Sub(killedAt) >= activeCooldown {
			delete(o.killedVictims, k)
		}
	}

	used, err := o.measureUsageFn()
	if err != nil {
		log.Warningf("Guest OOM killer: failed to measure memory usage: %v", err)
		return
	}

	trigger := triggerNone
	var (
		emergency      bool
		hostInfo       HostMemInfo
		usedCachedHost bool
	)

	if threshold > 0 && used >= threshold {
		trigger = triggerSandboxLimit
		emergency = used >= emergencyThreshold
	} else if o.hostEnabled() && used >= o.HostMinSandboxBytes {
		var hostErr error
		hostInfo, usedCachedHost, hostErr = o.sampleHostMemInfo(now, false /* forceFresh */)
		if hostErr != nil {
			if o.lastHostErrLog.IsZero() || now.Sub(o.lastHostErrLog) >= noVictimLogInterval {
				log.Warningf("Guest OOM killer: failed to read host /proc/meminfo: %v", hostErr)
				o.lastHostErrLog = now
			}
			return
		}
		if hostUsageMeetsThreshold(hostInfo.UsedBytes, hostInfo.TotalBytes, o.hostThresholdPct) {
			trigger = triggerHostPressure
			emergency = hostUsageMeetsEmergency(hostInfo.UsedBytes, hostInfo.TotalBytes, o.hostThresholdPct)
		}
	}

	if trigger == triggerNone {
		o.evictWaitUntil = time.Time{}
		if !o.lastKillTime.IsZero() && (o.lastKillVictimRSS == 0 || (o.lastKillUsage > used && (o.lastKillUsage-used) >= o.lastKillVictimRSS/2)) {
			o.lastKillTime = time.Time{}
			o.lastKillCooldown = 0
			o.lastKillVictimRSS = 0
		}
		return
	}

	// Respect cooldown after a recent kill so the dying victim has time to tear
	// down its address space and decommit its pages, unless pressure keeps
	// climbing past the emergency threshold. End cooldown early once the killed
	// victim's pages have visibly reclaimed (usage dropped by >= half its RSS).
	reclaimDone := o.lastKillVictimRSS > 0 && o.lastKillUsage > used && (o.lastKillUsage-used) >= o.lastKillVictimRSS/2
	inCooldown := !o.lastKillTime.IsZero() && !reclaimDone && now.Sub(o.lastKillTime) < activeCooldown
	if inCooldown && !o.shouldEscalateInCooldown(trigger, emergency, used, hostInfo) {
		return
	}

	// Anti-stampede re-check: if our host memory sample came from the rate-limit
	// cache and we are past cooldown (or considering emergency cooldown
	// escalation) and past any pending eviction grace window, take a fresh
	// /proc/meminfo sample before kicking off new evictions or killing a victim.
	// If another sandbox or cache eviction already relieved host RAM, or dropped
	// host usage below emergency while still inside cooldown, back off
	// immediately.
	waitingEvictGrace := !emergency && !o.evictWaitUntil.IsZero() && now.Before(o.evictWaitUntil)
	if waitingEvictGrace {
		return
	}
	if trigger == triggerHostPressure && usedCachedHost {
		fresh, _, hostErr := o.sampleHostMemInfo(now, true /* forceFresh */)
		if hostErr != nil {
			if o.lastHostErrLog.IsZero() || now.Sub(o.lastHostErrLog) >= noVictimLogInterval {
				log.Warningf("Guest OOM killer: failed to re-read host /proc/meminfo: %v", hostErr)
				o.lastHostErrLog = now
			}
			return
		}
		hostInfo = fresh
		if !hostUsageMeetsThreshold(hostInfo.UsedBytes, hostInfo.TotalBytes, o.hostThresholdPct) {
			o.evictWaitUntil = time.Time{}
			return
		}
		emergency = hostUsageMeetsEmergency(hostInfo.UsedBytes, hostInfo.TotalBytes, o.hostThresholdPct)
		if inCooldown && !o.shouldEscalateInCooldown(trigger, emergency, used, hostInfo) {
			return
		}
		if !emergency && !o.evictWaitUntil.IsZero() && now.Before(o.evictWaitUntil) {
			return
		}
	}
	escalatedInCooldown := inCooldown

	// Best-effort eviction of evictable caches before killing. If pressure is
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
		} else {
			// Eviction grace window has elapsed (checked above).
			o.evictWaitUntil = time.Time{}
		}
	}

	procs := o.snapshotProcsFn()
	for i := range procs {
		if _, ok := o.killedVictims[victimKey{tg: procs[i].TG, pid: procs[i].PID}]; ok {
			procs[i].RecentlyKilled = true
		}
	}

	scoreTotalMem := limitBytes
	if scoreTotalMem == 0 {
		scoreTotalMem = hostInfo.TotalBytes
	}
	if scoreTotalMem == 0 {
		scoreTotalMem = used
	}

	var eligibleRSS uint64
	for _, p := range procs {
		if _, ok := BadnessScore(p, scoreTotalMem); ok {
			eligibleRSS += p.RSSBytes
		}
	}

	victim, score, ok := SelectVictim(procs, scoreTotalMem)
	if !ok {
		if o.lastNoVictimLog.IsZero() || now.Sub(o.lastNoVictimLog) >= noVictimLogInterval {
			if trigger == triggerHostPressure {
				log.Warningf("Guest OOM killer: memory pressure with no eligible victim (trigger=%s host_used=%dMB host_total=%dMB host_pct=%d%% host_threshold=%d%% sandbox_used=%dMB sandbox_min=%dMB sandbox_limit=%dMB)",
					trigger, bytesToMB(hostInfo.UsedBytes), bytesToMB(hostInfo.TotalBytes),
					usagePercent(hostInfo.UsedBytes, hostInfo.TotalBytes), o.hostThresholdPct,
					bytesToMB(used), bytesToMB(o.HostMinSandboxBytes), bytesToMB(limitBytes))
			} else {
				log.Warningf("Guest OOM killer: memory pressure with no eligible victim (trigger=%s sandbox_used=%dMB threshold=%dMB sandbox_limit=%dMB)",
					trigger, bytesToMB(used), bytesToMB(threshold), bytesToMB(limitBytes))
			}
			o.lastNoVictimLog = now
		}
		return
	}

	// Guard against collateral-killing a small surviving daemon (such as an
	// agent harness or execd helper) while a recently-killed large victim is
	// still asynchronously decommitting MemoryFile pages. If our sandbox's own
	// usage is not climbing and the best remaining candidate is tiny compared
	// to the draining victim, wait for the pending reclaim to complete.
	if !o.lastKillTime.IsZero() && !reclaimDone && o.lastKillVictimRSS > 0 && used <= o.lastKillUsage {
		drainingUnaccounted := used > eligibleRSS && (used-eligibleRSS) >= o.lastKillVictimRSS/2
		candidateTiny := victim.RSSBytes < o.lastKillVictimRSS/4
		if (escalatedInCooldown || now.Sub(o.lastKillTime) < maxKillReclaimGrace) && drainingUnaccounted && candidateTiny {
			return
		}
	}

	// Re-check dynamic memory limit generation, active threshold, and pause
	// state synchronized with SIGKILL delivery under cfgMu so a concurrent
	// UpdateMemoryLimit invalidates in-flight decisions before any signal is
	// delivered.
	o.cfgMu.Lock()
	if o.limitGen != startLimitGen {
		o.cfgMu.Unlock()
		o.lastPressureCheck = time.Time{}
		return
	}
	if trigger == triggerSandboxLimit && (o.threshold == 0 || used < o.threshold) {
		o.cfgMu.Unlock()
		return
	}
	if o.isPausedFn() {
		o.cfgMu.Unlock()
		return
	}
	err = o.killVictimFn(victim)
	o.cfgMu.Unlock()
	if err != nil {
		log.Debugf("Guest OOM killer: failed to SIGKILL pid=%d comm=%q: %v", victim.PID, victim.Comm, err)
		return
	}

	killsMetric.Increment()
	if trigger == triggerHostPressure {
		hostKillsMetric.Increment()
	}
	o.lastKillTime = now
	o.lastKillCooldown = effectiveKillCooldown(o.KillCooldown, victim.RSSBytes)
	o.lastKillUsage = used
	o.lastKillVictimRSS = victim.RSSBytes
	o.lastKillTrigger = trigger
	if trigger == triggerHostPressure {
		o.lastKillHostUsage = hostInfo.UsedBytes
	} else {
		o.lastKillHostUsage = 0
	}
	o.evictWaitUntil = time.Time{}
	o.killedVictims[victimKey{tg: victim.TG, pid: victim.PID}] = now
	if trigger == triggerHostPressure {
		log.Warningf("Guest OOM killer: killed pid=%d comm=%q rss=%dMB oom_score_adj=%d score=%d (trigger=%s host_used=%dMB host_total=%dMB host_pct=%d%% host_threshold=%d%% sandbox_used=%dMB sandbox_min=%dMB sandbox_limit=%dMB)",
			victim.PID, victim.Comm, bytesToMB(victim.RSSBytes), victim.OOMScoreAdj, score,
			trigger, bytesToMB(hostInfo.UsedBytes), bytesToMB(hostInfo.TotalBytes),
			usagePercent(hostInfo.UsedBytes, hostInfo.TotalBytes), o.hostThresholdPct,
			bytesToMB(used), bytesToMB(o.HostMinSandboxBytes), bytesToMB(limitBytes))
	} else {
		log.Warningf("Guest OOM killer: killed pid=%d comm=%q rss=%dMB oom_score_adj=%d score=%d (trigger=%s sandbox_used=%dMB threshold=%dMB sandbox_limit=%dMB)",
			victim.PID, victim.Comm, bytesToMB(victim.RSSBytes), victim.OOMScoreAdj, score,
			trigger, bytesToMB(used), bytesToMB(threshold), bytesToMB(limitBytes))
	}
}

func (o *OOMKiller) measureHostMemInfo() (HostMemInfo, error) {
	if o.hostMeminfoFD == nil {
		return HostMemInfo{}, errNoHostMeminfoFD
	}
	return readMemInfoFD(o.hostMeminfoFD.FD(), o.meminfoBuf[:])
}

func (o *OOMKiller) measureCgroupMemStat() (CgroupMemStat, error) {
	if o.cgroupMemstatFD == nil {
		return CgroupMemStat{}, errNoCgroupMemstatFD
	}
	return readCgroupMemStatFD(o.cgroupMemstatFD.FD(), o.cgroupMemstatBuf[:])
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
	return o.k.SendExternalOOMKillThreadGroup(v.TG, OOMScoreAdjMin)
}

// measureUsage returns the estimated total host-resident memory for the sandbox
// by summing:
//  1. Committed MemoryFile backing bytes (shmem st_blocks * 512).
//  2. Sentry Go runtime resident memory (total mapped minus released to OS),
//     which is disjoint from MemoryFile and Mapped host mmaps.
//  3. Host-mapped file bytes tracked in usage.MemoryAccounting.Mapped, bounded
//     against actual host cgroup memory.stat residency so untouched direct
//     host-FD Gofer translations do not inflate sandbox memory pressure.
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
	committedBytes := saturatingAddUint64(mfBytes, goBytes)

	o.lastRawMapped = snapshot.Mapped
	o.lastVerifiedMapped = 0
	if snapshot.Mapped > 0 && o.measureCgroupStatFn != nil {
		st, statErr := o.measureCgroupStatFn()
		if statErr != nil {
			now := time.Now()
			if o.lastCgroupStatErrLog.IsZero() || now.Sub(o.lastCgroupStatErrLog) >= noVictimLogInterval {
				log.Warningf("Guest OOM killer: failed to read cgroup memory.stat: %v", statErr)
				o.lastCgroupStatErrLog = now
			}
		} else {
			o.lastVerifiedMapped = verifyMappedBytes(mfBytes, goBytes, snapshot.Mapped, st)
		}
	}
	return saturatingAddUint64(committedBytes, o.lastVerifiedMapped), nil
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

// SnapshotProcesses captures the current root-namespace process snapshot used
// by victim selection, preserving parent links through protected intermediates.
func (o *OOMKiller) SnapshotProcesses() []ProcessInfo {
	return o.snapshotProcesses()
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
		var parentPID kernel.ThreadID
		if parent := leader.Parent(); parent != nil {
			parentPID = parent.TGIDInRoot()
		}
		oomScoreAdj := leader.OOMScoreAdj()
		// Avoid locking Task.mu or MemoryManager.activeMu on unconditionally
		// protected or already-exiting thread groups, while retaining PID and
		// ParentPID so SelectVictim preserves process-tree ancestor links
		// through protected intermediates.
		if isGlobalInit || oomScoreAdj <= OOMScoreAdjMin {
			procs = append(procs, ProcessInfo{
				PID:          pid,
				ParentPID:    parentPID,
				OOMScoreAdj:  oomScoreAdj,
				IsGlobalInit: isGlobalInit,
				TG:           tg,
			})
			continue
		}
		if !tg.HasNonExitingTasks() {
			procs = append(procs, ProcessInfo{
				PID:         pid,
				ParentPID:   parentPID,
				OOMScoreAdj: oomScoreAdj,
				Exiting:     true,
				TG:          tg,
			})
			continue
		}
		m := getThreadGroupMM(tg, leader)
		if m == nil {
			procs = append(procs, ProcessInfo{
				PID:         pid,
				ParentPID:   parentPID,
				OOMScoreAdj: oomScoreAdj,
				TG:          tg,
			})
			continue
		}
		mfRSS, extRSS := m.ResidentSetSizeBreakdown()
		m.DecUsers(ctx)
		rss := effectiveProcessRSS(mfRSS, extRSS, o.lastRawMapped, o.lastVerifiedMapped)
		procs = append(procs, ProcessInfo{
			PID:          pid,
			ParentPID:    parentPID,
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

func effectiveKillCooldown(base time.Duration, victimRSS uint64) time.Duration {
	if victimRSS <= largeVictimReclaimThreshold {
		return base
	}
	gib := victimRSS >> 30
	scaled := base + time.Duration(gib)*reclaimGracePerGiB
	capGrace := maxKillReclaimGrace
	if base > capGrace {
		capGrace = base
	}
	if scaled > capGrace {
		return capGrace
	}
	return scaled
}

func bytesToMB(b uint64) uint64 {
	return b >> 20
}
