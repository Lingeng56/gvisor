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

package container

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/sandbox"
)

type fakeContainerManager struct {
	mu      sync.Mutex
	updates []uint64
	err     error
}

func (cm *fakeContainerManager) UpdateMemoryLimit(args *boot.UpdateMemoryLimitArgs, _ *struct{}) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cm.err != nil {
		return cm.err
	}
	cm.updates = append(cm.updates, args.MemoryLimitBytes)
	return nil
}

func (cm *fakeContainerManager) setErr(err error) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.err = err
}

func (cm *fakeContainerManager) snapshotUpdates() []uint64 {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	out := make([]uint64, len(cm.updates))
	copy(out, cm.updates)
	return out
}

func makeTempCgroupV2(t *testing.T, initialLimit int64) (cgroup.CgroupJSON, string) {
	t.Helper()
	cgRoot := t.TempDir()
	leafDir := filepath.Join(cgRoot, "leaf")
	if err := os.MkdirAll(leafDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cgRoot, "memory.max"), []byte("max"), 0644); err != nil {
		t.Fatalf("WriteFile(parent memory.max): %v", err)
	}
	memMaxPath := filepath.Join(leafDir, "memory.max")
	if err := os.WriteFile(memMaxPath, []byte(strconv.FormatInt(initialLimit, 10)), 0644); err != nil {
		t.Fatalf("WriteFile(leaf memory.max): %v", err)
	}
	raw := fmt.Sprintf(`{"cgroupv2":{"mountpoint":%q,"path":"leaf","controllers":["cpu","cpuset","io","memory","pids"]}}`, cgRoot)
	var cgJSON cgroup.CgroupJSON
	if err := json.Unmarshal([]byte(raw), &cgJSON); err != nil {
		t.Fatalf("json.Unmarshal(cgroupv2): %v", err)
	}
	return cgJSON, memMaxPath
}

func TestContainerUpdatePropagatesMemoryLimitAndHandlesFailures(t *testing.T) {
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "control.sock")
	srv, err := controlserver.Create(socketPath)
	if err != nil {
		t.Fatalf("controlserver.Create: %v", err)
	}
	t.Cleanup(func() { srv.Stop(0) })

	// URPC registers methods under the receiver type name "containerManager".
	type containerManager struct {
		*fakeContainerManager
	}
	cm := &fakeContainerManager{}
	srv.Register(&containerManager{fakeContainerManager: cm})
	if err := srv.StartServing(); err != nil {
		t.Fatalf("StartServing: %v", err)
	}

	int64Ptr := func(v int64) *int64 { return &v }
	const (
		lim1G = int64(1 << 30)
		lim2G = int64(2 << 30)
		lim4G = int64(4 << 30)
	)
	cgJSON, memMaxPath := makeTempCgroupV2(t, lim2G)
	c := &Container{
		ID:         "root-cid",
		Status:     Running,
		allowWrite: true,
		Spec: &specs.Spec{
			Linux: &specs.Linux{
				Resources: &specs.LinuxResources{
					Memory: &specs.LinuxMemory{Limit: int64Ptr(lim2G)},
				},
			},
		},
		Sandbox: &sandbox.Sandbox{
			ID:                "root-cid",
			ControlSocketPath: socketPath,
			CgroupJSON:        cgJSON,
		},
		Saver: StateFile{
			RootDir: dir,
			ID:      FullID{SandboxID: "root-cid", ContainerID: "root-cid"},
		},
	}

	// 1. Increase 2 GiB -> 4 GiB.
	if err := c.Update(&specs.LinuxResources{
		Memory: &specs.LinuxMemory{Limit: int64Ptr(lim4G)},
	}); err != nil {
		t.Fatalf("Update(4 GiB): %v", err)
	}
	if updates := cm.snapshotUpdates(); len(updates) != 1 || updates[0] != uint64(lim4G) {
		t.Fatalf("RPC updates after 4 GiB increase = %v, want [%d]", updates, lim4G)
	}

	// 2. Decrease 4 GiB -> 1 GiB.
	if err := c.Update(&specs.LinuxResources{
		Memory: &specs.LinuxMemory{Limit: int64Ptr(lim1G)},
	}); err != nil {
		t.Fatalf("Update(1 GiB): %v", err)
	}
	if updates := cm.snapshotUpdates(); len(updates) != 2 || updates[1] != uint64(lim1G) {
		t.Fatalf("RPC updates after 1 GiB decrease = %v, want [..., %d]", updates, lim1G)
	}

	// 3. Failed cgroup update (invalid unified key after memory.max write) must
	// roll back cgroup to 1 GiB and must NOT notify the sandbox.
	if err := c.Update(&specs.LinuxResources{
		Memory:  &specs.LinuxMemory{Limit: int64Ptr(lim4G)},
		Unified: map[string]string{"invalid/key": "123"},
	}); err == nil {
		t.Fatalf("expected Update to fail on invalid unified cgroup key")
	}
	if updates := cm.snapshotUpdates(); len(updates) != 2 {
		t.Fatalf("RPC updates changed on failed cgroup update: got %v, want length 2", updates)
	}
	gotRaw, err := os.ReadFile(memMaxPath)
	if err != nil {
		t.Fatalf("ReadFile(memory.max): %v", err)
	}
	if string(gotRaw) != strconv.FormatInt(lim1G, 10) {
		t.Fatalf("memory.max after failed cgroup update = %q, want preserved %d", string(gotRaw), lim1G)
	}

	// 4. Failed RPC must roll back cgroup to preserved 1 GiB limit and leave
	// spec unchanged.
	cm.setErr(errors.New("rpc unavailable"))
	if err := c.Update(&specs.LinuxResources{
		Memory: &specs.LinuxMemory{Limit: int64Ptr(lim4G)},
	}); err == nil {
		t.Fatalf("expected Update to fail when sandbox RPC fails")
	}
	gotRaw, err = os.ReadFile(memMaxPath)
	if err != nil {
		t.Fatalf("ReadFile(memory.max): %v", err)
	}
	if string(gotRaw) != strconv.FormatInt(lim1G, 10) {
		t.Fatalf("memory.max after failed RPC rollback = %q, want preserved %d", string(gotRaw), lim1G)
	}
	if *c.Spec.Linux.Resources.Memory.Limit != lim1G {
		t.Fatalf("spec memory limit mutated on failed RPC: got %d, want %d", *c.Spec.Linux.Resources.Memory.Limit, lim1G)
	}

	// 5. Updating to unlimited (-1 -> memory.max="max") propagates 0.
	cm.setErr(nil)
	if err := c.Update(&specs.LinuxResources{
		Memory: &specs.LinuxMemory{Limit: int64Ptr(-1)},
	}); err != nil {
		t.Fatalf("Update(-1 unlimited): %v", err)
	}
	if updates := cm.snapshotUpdates(); len(updates) != 3 || updates[2] != 0 {
		t.Fatalf("RPC updates after unlimited update = %v, want [..., 0]", updates)
	}
}

func makeTempCgroupV2Raw(t *testing.T, parentLimit, leafLimit string) (cgroup.CgroupJSON, string, string) {
	t.Helper()
	cgRoot := t.TempDir()
	leafDir := filepath.Join(cgRoot, "leaf")
	if err := os.MkdirAll(leafDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cgRoot, "memory.max"), []byte(parentLimit), 0644); err != nil {
		t.Fatalf("WriteFile(parent memory.max): %v", err)
	}
	memMaxPath := filepath.Join(leafDir, "memory.max")
	if err := os.WriteFile(memMaxPath, []byte(leafLimit), 0644); err != nil {
		t.Fatalf("WriteFile(leaf memory.max): %v", err)
	}
	cpuMaxPath := filepath.Join(leafDir, "cpu.max")
	if err := os.WriteFile(cpuMaxPath, []byte("max 100000"), 0644); err != nil {
		t.Fatalf("WriteFile(leaf cpu.max): %v", err)
	}
	raw := fmt.Sprintf(`{"cgroupv2":{"mountpoint":%q,"path":"leaf","controllers":["cpu","cpuset","io","memory","pids"]}}`, cgRoot)
	var cgJSON cgroup.CgroupJSON
	if err := json.Unmarshal([]byte(raw), &cgJSON); err != nil {
		t.Fatalf("json.Unmarshal(cgroupv2): %v", err)
	}
	return cgJSON, memMaxPath, cpuMaxPath
}

func TestContainerUpdateRollbackRestoresUnsetMemoryMax(t *testing.T) {
	int64Ptr := func(v int64) *int64 { return &v }
	const (
		lim2G = int64(2 << 30)
		lim8G = int64(8 << 30)
	)

	for _, tc := range []struct {
		name        string
		parentLimit string
		prevRes     *specs.LinuxResources
	}{
		{
			name:        "unlimited_parent_nil_resources",
			parentLimit: "max",
			prevRes:     nil,
		},
		{
			name:        "unlimited_parent_nil_memory",
			parentLimit: "max",
			prevRes:     &specs.LinuxResources{},
		},
		{
			name:        "finite_parent_unset_leaf_limit",
			parentLimit: strconv.FormatInt(lim8G, 10),
			prevRes:     &specs.LinuxResources{Memory: &specs.LinuxMemory{}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			socketPath := filepath.Join(dir, "control.sock")
			srv, err := controlserver.Create(socketPath)
			if err != nil {
				t.Fatalf("controlserver.Create: %v", err)
			}
			t.Cleanup(func() { srv.Stop(0) })

			type containerManager struct {
				*fakeContainerManager
			}
			cm := &fakeContainerManager{err: errors.New("rpc unavailable")}
			srv.Register(&containerManager{fakeContainerManager: cm})
			if err := srv.StartServing(); err != nil {
				t.Fatalf("StartServing: %v", err)
			}

			cgJSON, memMaxPath, _ := makeTempCgroupV2Raw(t, tc.parentLimit, "max")
			c := &Container{
				ID:         "root-cid",
				Status:     Running,
				allowWrite: true,
				Spec: &specs.Spec{
					Linux: &specs.Linux{
						Resources: tc.prevRes,
					},
				},
				Sandbox: &sandbox.Sandbox{
					ID:                "root-cid",
					ControlSocketPath: socketPath,
					CgroupJSON:        cgJSON,
				},
				Saver: StateFile{
					RootDir: dir,
					ID:      FullID{SandboxID: "root-cid", ContainerID: "root-cid"},
				},
			}

			// 1. Failing RPC after writing a finite limit must roll leaf memory.max back to "max".
			if err := c.Update(&specs.LinuxResources{
				Memory: &specs.LinuxMemory{Limit: int64Ptr(lim2G)},
			}); err == nil {
				t.Fatalf("expected Update to fail on RPC error")
			}
			gotRaw, err := os.ReadFile(memMaxPath)
			if err != nil {
				t.Fatalf("ReadFile(memory.max): %v", err)
			}
			if string(gotRaw) != "max" {
				t.Fatalf("leaf memory.max after RPC rollback = %q, want %q", string(gotRaw), "max")
			}
			if c.Spec.Linux.Resources != tc.prevRes {
				t.Fatalf("Spec.Linux.Resources mutated on failed Update")
			}

			// 2. Partial cg.Update failure (invalid unified key after memory.max write)
			// must also roll leaf memory.max back to "max".
			if err := c.Update(&specs.LinuxResources{
				Memory:  &specs.LinuxMemory{Limit: int64Ptr(lim2G)},
				Unified: map[string]string{"invalid/key": "123"},
			}); err == nil {
				t.Fatalf("expected Update to fail on invalid unified key")
			}
			gotRaw, err = os.ReadFile(memMaxPath)
			if err != nil {
				t.Fatalf("ReadFile(memory.max): %v", err)
			}
			if string(gotRaw) != "max" {
				t.Fatalf("leaf memory.max after partial cg.Update rollback = %q, want %q", string(gotRaw), "max")
			}
		})
	}
}

func TestContainerUpdateCompatibleWithOlderSentryWithoutUpdateMemoryLimitRPC(t *testing.T) {
	dir := t.TempDir()
	socketPath := filepath.Join(dir, "control.sock")
	srv, err := controlserver.Create(socketPath)
	if err != nil {
		t.Fatalf("controlserver.Create: %v", err)
	}
	t.Cleanup(func() { srv.Stop(0) })

	// Start a control server without registering containerManager.UpdateMemoryLimit,
	// simulating an older running sentry after a runsc CLI upgrade.
	if err := srv.StartServing(); err != nil {
		t.Fatalf("StartServing: %v", err)
	}

	int64Ptr := func(v int64) *int64 { return &v }
	uint64Ptr := func(v uint64) *uint64 { return &v }
	const (
		lim2G = int64(2 << 30)
		lim4G = int64(4 << 30)
	)
	cgJSON, memMaxPath, cpuMaxPath := makeTempCgroupV2Raw(t, "max", strconv.FormatInt(lim2G, 10))
	c := &Container{
		ID:         "root-cid",
		Status:     Running,
		allowWrite: true,
		Spec: &specs.Spec{
			Linux: &specs.Linux{
				Resources: &specs.LinuxResources{
					Memory: &specs.LinuxMemory{Limit: int64Ptr(lim2G)},
				},
			},
		},
		Sandbox: &sandbox.Sandbox{
			ID:                "root-cid",
			ControlSocketPath: socketPath,
			CgroupJSON:        cgJSON,
		},
		Saver: StateFile{
			RootDir: dir,
			ID:      FullID{SandboxID: "root-cid", ContainerID: "root-cid"},
		},
	}

	// 1. CPU-only update where runsc/cmd/update.go copies the existing
	// Memory.Limit unchanged must succeed without failing on the missing RPC.
	if err := c.Update(&specs.LinuxResources{
		CPU: &specs.LinuxCPU{
			Quota:  int64Ptr(50000),
			Period: uint64Ptr(100000),
		},
		Memory: &specs.LinuxMemory{Limit: int64Ptr(lim2G)},
	}); err != nil {
		t.Fatalf("CPU-only Update with inherited Memory.Limit failed against older sentry: %v", err)
	}
	gotCPU, err := os.ReadFile(cpuMaxPath)
	if err != nil {
		t.Fatalf("ReadFile(cpu.max): %v", err)
	}
	if string(gotCPU) != "50000 100000" {
		t.Fatalf("cpu.max after CPU-only update = %q, want %q", string(gotCPU), "50000 100000")
	}
	gotMem, err := os.ReadFile(memMaxPath)
	if err != nil {
		t.Fatalf("ReadFile(memory.max): %v", err)
	}
	if string(gotMem) != strconv.FormatInt(lim2G, 10) {
		t.Fatalf("memory.max after CPU-only update = %q, want %d", string(gotMem), lim2G)
	}

	// Verify CPU-only update with inherited Memory.Limit does not even call
	// UpdateMemoryLimit on a sentry that DOES implement it.
	socketPath2 := filepath.Join(dir, "control-new.sock")
	srv2, err := controlserver.Create(socketPath2)
	if err != nil {
		t.Fatalf("controlserver.Create(new): %v", err)
	}
	t.Cleanup(func() { srv2.Stop(0) })
	type containerManager struct {
		*fakeContainerManager
	}
	cm := &fakeContainerManager{}
	srv2.Register(&containerManager{fakeContainerManager: cm})
	if err := srv2.StartServing(); err != nil {
		t.Fatalf("StartServing(new): %v", err)
	}
	c.Sandbox.ControlSocketPath = socketPath2
	if err := c.Update(&specs.LinuxResources{
		CPU: &specs.LinuxCPU{
			Quota:  int64Ptr(75000),
			Period: uint64Ptr(100000),
		},
		Memory: &specs.LinuxMemory{Limit: int64Ptr(lim2G)},
	}); err != nil {
		t.Fatalf("CPU-only Update against new sentry failed: %v", err)
	}
	if updates := cm.snapshotUpdates(); len(updates) != 0 {
		t.Fatalf("CPU-only Update with inherited Memory.Limit invoked UpdateMemoryLimit RPC %v, want 0 calls", updates)
	}

	// 2. An actual memory limit change against an older sentry lacking
	// UpdateMemoryLimit must also preserve host cgroup update compatibility
	// instead of rolling back on urpc.ErrUnknownMethod.
	c.Sandbox.ControlSocketPath = socketPath
	if err := c.Update(&specs.LinuxResources{
		Memory: &specs.LinuxMemory{Limit: int64Ptr(lim4G)},
	}); err != nil {
		t.Fatalf("Memory limit Update against older sentry failed: %v", err)
	}
	gotMem, err = os.ReadFile(memMaxPath)
	if err != nil {
		t.Fatalf("ReadFile(memory.max): %v", err)
	}
	if string(gotMem) != strconv.FormatInt(lim4G, 10) {
		t.Fatalf("memory.max after memory update against older sentry = %q, want %d", string(gotMem), lim4G)
	}
	if *c.Spec.Linux.Resources.Memory.Limit != lim4G {
		t.Fatalf("spec memory limit = %d, want %d", *c.Spec.Linux.Resources.Memory.Limit, lim4G)
	}
}
