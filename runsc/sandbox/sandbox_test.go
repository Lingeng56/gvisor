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

package sandbox

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/cgroup"
)

func TestGetGCSURIFromImagePath(t *testing.T) {
	tmpDir := t.TempDir()

	testCases := []struct {
		name      string
		content   string
		writeOpts bool
		want      string
	}{
		{
			name:      "missing file",
			writeOpts: false,
			want:      "",
		},
		{
			name:      "invalid json",
			content:   "not valid json",
			writeOpts: true,
			want:      "",
		},
		{
			name:      "empty bucket",
			content:   `{"bucket": ""}`,
			writeOpts: true,
			want:      "",
		},
		{
			name:      "bucket only",
			content:   `{"bucket": "my-test-bucket"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket",
		},
		{
			name:      "bucket with object prefix",
			content:   `{"bucket": "my-test-bucket", "object_prefix": "snapshots/test/"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket/snapshots/test/",
		},
		{
			name:      "bucket with leading slash in object prefix",
			content:   `{"bucket": "my-test-bucket", "object_prefix": "/snapshots/test/"}`,
			writeOpts: true,
			want:      "gs://my-test-bucket/snapshots/test/",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			subDir := filepath.Join(tmpDir, tc.name)
			if err := os.MkdirAll(subDir, 0755); err != nil {
				t.Fatalf("failed to create directory: %v", err)
			}
			if tc.writeOpts {
				optsPath := filepath.Join(subDir, checkpointGCSOptsFileName)
				if err := os.WriteFile(optsPath, []byte(tc.content), 0644); err != nil {
					t.Fatalf("failed to write %s: %v", optsPath, err)
				}
			}
			got := getGCSURIFromImagePath(subDir)
			if got != tc.want {
				t.Errorf("getGCSURIFromImagePath(%q) = %q, want %q", subDir, got, tc.want)
			}
		})
	}
}

type fakeCgroup struct {
	cgroup.Cgroup
	numCPU      int
	numCPUErr   error
	cpuQuota    int64
	cpuPeriod   int64
	memLimit    uint64
	memLimitErr error
}

func (f *fakeCgroup) NumCPU() (int, error) {
	return f.numCPU, f.numCPUErr
}

func (f *fakeCgroup) CPUQuota() (int64, error) {
	return f.cpuQuota, nil
}

func (f *fakeCgroup) CPUPeriod() (int64, error) {
	return f.cpuPeriod, nil
}

func (f *fakeCgroup) MemoryLimit() (uint64, error) {
	return f.memLimit, f.memLimitErr
}

func TestCalculateCPUNum(t *testing.T) {
	for _, tc := range []struct {
		name            string
		numCPU          int
		numCPUErr       error
		cpuQuota        int64
		cpuPeriod       int64
		cpuNumFromQuota bool
		want            int
	}{
		{
			name:      "cgroup NumCPU error fallback to runtime.NumCPU",
			numCPUErr: errors.New("cgroup cpuset read error"),
			want:      runtime.NumCPU(),
		},
		{
			name:   "cgroup NumCPU success",
			numCPU: 8,
			want:   8,
		},
		{
			name:            "cgroup NumCPU error fallback with quota limit",
			numCPUErr:       errors.New("cgroup cpuset read error"),
			cpuQuota:        400000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            min(runtime.NumCPU(), 4),
		},
		{
			name:            "cgroup NumCPU error fallback with low quota minCPUs floor",
			numCPUErr:       errors.New("cgroup cpuset read error"),
			cpuQuota:        100000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            min(runtime.NumCPU(), 2),
		},
		{
			name:            "cgroup NumCPU success with quota limit",
			numCPU:          16,
			cpuQuota:        400000,
			cpuPeriod:       100000,
			cpuNumFromQuota: true,
			want:            4,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := &fakeCgroup{
				numCPU:    tc.numCPU,
				numCPUErr: tc.numCPUErr,
				cpuQuota:  tc.cpuQuota,
				cpuPeriod: tc.cpuPeriod,
			}
			gotNum, gotQuota, gotPeriod, err := calculateCPUNum(cg, tc.cpuNumFromQuota)
			if err != nil {
				t.Fatalf("calculateCPUNum failed: %v", err)
			}
			if gotNum != tc.want {
				t.Errorf("calculateCPUNum() got cpuNum = %d, want %d", gotNum, tc.want)
			}
			if gotQuota != tc.cpuQuota {
				t.Errorf("calculateCPUNum() got cpuQuota = %d, want %d", gotQuota, tc.cpuQuota)
			}
			if gotPeriod != tc.cpuPeriod {
				t.Errorf("calculateCPUNum() got cpuPeriod = %d, want %d", gotPeriod, tc.cpuPeriod)
			}
		})
	}
}

func TestResolveMemoryLimits(t *testing.T) {
	const hostMem = 16 << 30 // 16 GiB

	t.Run("no cgroup reports host RAM to guest but zero finite sandbox limit", func(t *testing.T) {
		totalMem, sandboxLimit, err := resolveMemoryLimits(nil, hostMem)
		if err != nil {
			t.Fatalf("resolveMemoryLimits(nil): %v", err)
		}
		if totalMem != hostMem {
			t.Errorf("totalMem = %d, want %d", totalMem, hostMem)
		}
		if sandboxLimit != 0 {
			t.Errorf("sandboxLimit = %d, want 0 (unlimited)", sandboxLimit)
		}
	})

	t.Run("cgroup v2 max limit reports host RAM to guest but zero finite sandbox limit", func(t *testing.T) {
		// When both leaf and parent memory.max are "max", cgroupV2.MemoryLimit
		// returns math.MaxUint64.
		cg := &fakeCgroup{memLimit: math.MaxUint64}
		totalMem, sandboxLimit, err := resolveMemoryLimits(cg, hostMem)
		if err != nil {
			t.Fatalf("resolveMemoryLimits(v2 max): %v", err)
		}
		if totalMem != hostMem {
			t.Errorf("totalMem = %d, want %d", totalMem, hostMem)
		}
		if sandboxLimit != 0 {
			t.Errorf("sandboxLimit = %d, want 0 (unlimited)", sandboxLimit)
		}
	})

	t.Run("cgroup v1 unlimited sentinel reports zero finite sandbox limit", func(t *testing.T) {
		const v1Unlimited = uint64(9223372036854771712) // PAGE_COUNTER_MAX * 4096
		cg := &fakeCgroup{memLimit: v1Unlimited}
		totalMem, sandboxLimit, err := resolveMemoryLimits(cg, hostMem)
		if err != nil {
			t.Fatalf("resolveMemoryLimits(v1 unlimited): %v", err)
		}
		if totalMem != hostMem {
			t.Errorf("totalMem = %d, want %d", totalMem, hostMem)
		}
		if sandboxLimit != 0 {
			t.Errorf("sandboxLimit = %d, want 0 (unlimited)", sandboxLimit)
		}
	})

	t.Run("finite cgroup limit sets both totalMem and sandboxLimit", func(t *testing.T) {
		const limit = 2 << 30
		cg := &fakeCgroup{memLimit: limit}
		totalMem, sandboxLimit, err := resolveMemoryLimits(cg, hostMem)
		if err != nil {
			t.Fatalf("resolveMemoryLimits(2 GiB): %v", err)
		}
		if totalMem != limit {
			t.Errorf("totalMem = %d, want %d", totalMem, limit)
		}
		if sandboxLimit != limit {
			t.Errorf("sandboxLimit = %d, want %d", sandboxLimit, limit)
		}
	})
}

type fakeUpdateContainerManager struct {
	mu       sync.Mutex
	received []uint64
}

func (cm *fakeUpdateContainerManager) UpdateMemoryLimit(args *boot.UpdateMemoryLimitArgs, _ *struct{}) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.received = append(cm.received, args.MemoryLimitBytes)
	return nil
}

func (cm *fakeUpdateContainerManager) snapshot() []uint64 {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	out := make([]uint64, len(cm.received))
	copy(out, cm.received)
	return out
}

func TestUpdateMemoryLimitRPC(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "control.sock")
	srv, err := controlserver.Create(socketPath)
	if err != nil {
		t.Fatalf("controlserver.Create: %v", err)
	}
	t.Cleanup(func() { srv.Stop(0) })

	// Register under the expected URPC object name "containerManager".
	type containerManager struct {
		*fakeUpdateContainerManager
	}
	rec := &fakeUpdateContainerManager{}
	srv.Register(&containerManager{fakeUpdateContainerManager: rec})
	if err := srv.StartServing(); err != nil {
		t.Fatalf("StartServing: %v", err)
	}

	s := &Sandbox{ID: "test-sb", ControlSocketPath: socketPath}
	want := []uint64{4 << 30, 1 << 30, 0}
	for _, lim := range want {
		if err := s.UpdateMemoryLimit(lim); err != nil {
			t.Fatalf("UpdateMemoryLimit(%d): %v", lim, err)
		}
	}
	got := rec.snapshot()
	if len(got) != len(want) {
		t.Fatalf("received = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("received[%d] = %d, want %d", i, got[i], want[i])
		}
	}
}
