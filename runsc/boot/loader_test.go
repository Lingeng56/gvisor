// Copyright 2018 The gVisor Authors.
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

package boot

import (
	"bytes"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/oomkiller"
	"gvisor.dev/gvisor/pkg/sentry/seccheck"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/fsgofer"
	"gvisor.dev/gvisor/runsc/specutils"
)

func init() {
	// Reserve the initial thread for main so capability tests use threads that
	// can exit if restoration fails. Locking during init pins main to this thread:
	// https://pkg.go.dev/runtime#LockOSThread.
	runtime.LockOSThread()

	log.SetLevel(log.Debug)
	if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
		panic(err)
	}
}

func testConfig() *config.Config {
	testFlags := flag.NewFlagSet("test", flag.ContinueOnError)
	config.RegisterFlags(testFlags)
	conf, err := config.NewFromFlags(testFlags)
	if err != nil {
		panic(err)
	}
	// Change test defaults.
	conf.RootDir = "unused_root_dir"
	conf.Network = config.NetworkNone
	conf.DisableSeccomp = true
	return conf
}

// testSpec returns a simple spec that can be used in tests.
func testSpec() *specs.Spec {
	return &specs.Spec{
		// The host filesystem root is the sandbox root.
		Root: &specs.Root{
			Path:     "/",
			Readonly: true,
		},
		Process: &specs.Process{
			Args: []string{"/bin/true"},
		},
	}
}

// startGofer starts a new gofer routine serving 'root' path. It returns the
// sandbox side of the connection, and a function that when called will stop the
// gofer.
func startGofer(root string, conf *config.Config) (int, func(), error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, nil, err
	}
	sandboxEnd, goferEnd := fds[0], fds[1]

	socket, err := unet.NewSocket(goferEnd)
	if err != nil {
		unix.Close(sandboxEnd)
		unix.Close(goferEnd)
		return 0, nil, fmt.Errorf("error creating server on FD %d: %v", goferEnd, err)
	}
	server := lisafs.NewServer()
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{
		HostUDS:            conf.GetHostUDS(),
		HostFifo:           conf.HostFifo,
		DonateMountPointFD: conf.DirectFS,
	})
	c, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(true), connImpl)
	if err != nil {
		return 0, nil, err
	}
	server.StartConnection(c)
	// Closing the gofer socket will stop the gofer and exit goroutine above.
	cleanup := func() {
		if err := socket.Close(); err != nil {
			log.Warningf("Error closing gofer socket: %v", err)
		}
		server.Wait()
		server.Destroy()
	}
	return sandboxEnd, cleanup, nil
}

func createLoader(conf *config.Config, spec *specs.Spec) (*Loader, func(), error) {
	return createLoaderWithArgs(conf, spec, nil)
}

func createLoaderWithArgs(conf *config.Config, spec *specs.Spec, mutate func(*Args)) (*Loader, func(), error) {
	sock := fmt.Sprintf("\x00loader-test.%010d", rand.Int())
	fd, err := server.CreateSocket(sock)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create socket: %w", err)
	}
	sandEnd, cleanup, err := startGofer(spec.Root.Path, conf)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to start gofer: %w", err)
	}

	// Loader takes ownership of stdio. Open /dev/null when mutate != nil so
	// earlier tests in the same process cannot leave os.Stdin pointing at an
	// unimportable FD (e.g. a closed/reused directory FD).
	var stdio []int
	if mutate != nil {
		for range 3 {
			devNullFD, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
			if err != nil {
				for _, sfd := range stdio {
					_ = unix.Close(sfd)
				}
				cleanup()
				return nil, nil, fmt.Errorf("failed to open /dev/null: %w", err)
			}
			stdio = append(stdio, devNullFD)
		}
	} else {
		for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
			fd := int(f.Fd())
			newFd, err := unix.Dup(fd)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to dup FD %d: %w", fd, err)
			}
			stdio = append(stdio, newFd)
		}
	}

	args := Args{
		ID:               "foo",
		Spec:             spec,
		Conf:             conf,
		ControllerFD:     fd,
		GoferFDs:         []int{sandEnd},
		DevGoferFD:       -1,
		StdioFDs:         stdio,
		GoferMountConfs:  []specutils.GoferMountConf{{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}},
		PodInitConfigFD:  -1,
		ExecFD:           -1,
		RootfsUpperTarFD: -1,
		CPUDMALatencyFD:  -1,
	}
	if mutate != nil {
		mutate(&args)
	}
	l, err := New(args)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("boot.New: %w", err)
	}
	return l, cleanup, nil
}

// TestRun runs a simple application in a sandbox and checks that it succeeds.
func TestRun(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}

	defer l.Destroy()
	defer cleanup()

	// Start a goroutine to read the start chan result, otherwise Run will
	// block forever.
	var resultChanErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		resultChanErr = <-l.ctrl.manager.startResultChan
		wg.Done()
	}()

	// Run the container.
	if err := l.Run(); err != nil {
		t.Errorf("error running container: %v", err)
	}

	// We should have not gotten an error on the startResultChan.
	wg.Wait()
	if resultChanErr != nil {
		t.Errorf("error on startResultChan: %v", resultChanErr)
	}

	// Wait for the application to exit.  It should succeed.
	if status := l.WaitExit(); !status.Exited() || status.ExitStatus() != 0 {
		t.Errorf("application exited with %s, want exit status 0", status)
	}
}

// TestStartSignal tests that the controller Start message will cause
// WaitForStartSignal to return.
func TestStartSignal(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	// We aren't going to wait on this application, so the control server
	// needs to be shut down manually.
	defer l.ctrl.srv.Stop(time.Hour)

	// Start a goroutine that calls WaitForStartSignal and writes to a
	// channel when it returns.
	waitFinished := make(chan struct{})
	go func() {
		l.WaitForStartSignal()
		// Pretend that Run() executed and returned no error.
		l.ctrl.manager.startResultChan <- nil
		waitFinished <- struct{}{}
	}()

	// Nothing has been written to the channel, so waitFinished should not
	// return.  Give it a little bit of time to make sure the goroutine has
	// started.
	select {
	case <-waitFinished:
		t.Errorf("WaitForStartSignal completed but it should not have")
	case <-time.After(50 * time.Millisecond):
		// OK.
	}

	// Trigger the control server StartRoot method.
	cid := "foo"
	if err := l.ctrl.manager.StartRoot(&cid, nil); err != nil {
		t.Errorf("error calling StartRoot: %v", err)
	}

	// Now WaitForStartSignal should return (within a short amount of
	// time).
	select {
	case <-waitFinished:
		// OK.
	case <-time.After(50 * time.Millisecond):
		t.Errorf("WaitForStartSignal did not complete but it should have")
	}
}

// Test that network=host with raw sockets enabled requires CAP_NET_RAW on the
// host.
func TestHostnetWithRawSockets(t *testing.T) {
	// Capabilities are per-thread. Pin before saving or changing them.
	runtime.LockOSThread()
	restoreFailed := false
	t.Cleanup(func() {
		if !restoreFailed {
			runtime.UnlockOSThread()
		}
	})

	// Drop CAP_NET_RAW from effective capabilities, if we have it.
	pid := os.Getpid()
	caps, err := capability.NewPid2(0)
	if err != nil {
		t.Fatalf("error getting capabilities for pid %d: %v", pid, err)
	}
	if err := caps.Load(); err != nil {
		t.Fatalf("error loading capabilities: %v", err)
	}
	if caps.Get(capability.EFFECTIVE, capability.CAP_NET_RAW) {
		caps.Unset(capability.EFFECTIVE, capability.CAP_NET_RAW)
		if err := caps.Apply(capability.CAPS); err != nil {
			t.Fatalf("error applying capabilities: %v", err)
		}
		t.Cleanup(func() {
			caps.Set(capability.EFFECTIVE, capability.CAP_NET_RAW)
			if err := caps.Apply(capability.CAPS); err != nil {
				// Do not return a thread with altered capabilities to the runtime.
				restoreFailed = true
				t.Errorf("error restoring capabilities: %v", err)
			}
		})
	}

	// Configure host network with raw sockets.
	conf := testConfig()
	conf.Network = config.NetworkHost
	conf.EnableRaw = true

	// Creating loader should fail.
	l, err := New(Args{
		ID:              "should-fail",
		Spec:            testSpec(),
		Conf:            conf,
		DevGoferFD:      -1,
		PodInitConfigFD: -1,
		ExecFD:          -1,
		CPUDMALatencyFD: -1,
	})
	if err == nil {
		l.Destroy()
		t.Fatalf("expected loader.New() to fail but it did not")
	}
	// Error message must be about CAP_NET_RAW.
	if !strings.Contains(err.Error(), "CAP_NET_RAW") {
		t.Errorf("expected error to contain CAP_NET_RAW but got %q", err)
	}
}

type CreateMountTestcase struct {
	name string
	// Spec that will be used to create the mount manager.  Note
	// that we can't mount procfs without a kernel, so each spec
	// MUST contain something other than procfs mounted at /proc.
	spec specs.Spec
	// Paths that are expected to exist in the resulting fs.
	expectedPaths []string
}

func createMountTestcases() []*CreateMountTestcase {
	testCases := []*CreateMountTestcase{
		{
			// Only proc.
			name: "only proc mount",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
				},
			},
			// /proc, /dev, and /sys should always be mounted.
			expectedPaths: []string{"/proc", "/dev", "/sys"},
		},
		{
			// Mount at a deep path, with many components that do
			// not exist in the root.
			name: "deep mount path",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/some/very/very/deep/path",
						Type:        "tmpfs",
					},
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
				},
			},
			// /some/deep/path should be mounted, along with /proc, /dev, and /sys.
			expectedPaths: []string{"/some/very/very/deep/path", "/proc", "/dev", "/sys"},
		},
		{
			// Mounts are nested inside each other.
			name: "nested mounts",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/qux",
						Type:        "tmpfs",
					},
					{
						// File mounts with the same prefix.
						Destination: "/foo/qux-quz",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/bar",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/bar/baz",
						Type:        "tmpfs",
					},
					{
						// A deep path that is in foo but not the other mounts.
						Destination: "/foo/some/very/very/deep/path",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/foo", "/foo/bar", "/foo/bar/baz", "/foo/qux",
				"/foo/qux-quz", "/foo/some/very/very/deep/path", "/proc", "/dev", "/sys"},
		},
		{
			name: "mount inside /dev",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev",
						Type:        "tmpfs",
					},
					{
						// Mount with the same prefix.
						Destination: "/dev/fd-foo",
						Type:        "tmpfs",
					},
					{
						// Unsupported fs type.
						Destination: "/dev/mqueue",
						Type:        "mqueue",
					},
					{
						Destination: "/dev/foo",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev/bar",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/proc", "/dev", "/dev/fd-foo", "/dev/foo", "/dev/bar", "/sys"},
		},
		{
			name: "mounts inside mandatory mounts",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/sys/bar",
						Type:        "tmpfs",
					},
					{
						Destination: "/tmp/baz",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev/goo",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/proc", "/sys", "/sys/bar", "/tmp", "/tmp/baz", "/dev/goo"},
		},
	}

	return testCases
}

// Test that MountNamespace can be created with various specs.
func TestCreateMountNamespace(t *testing.T) {
	for _, tc := range createMountTestcases() {
		t.Run(tc.name, func(t *testing.T) {
			spec := testSpec()
			spec.Mounts = tc.spec.Mounts
			spec.Root = tc.spec.Root

			t.Logf("Using root: %q", spec.Root.Path)
			l, loaderCleanup, err := createLoader(testConfig(), spec)
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			defer l.Destroy()
			defer loaderCleanup()

			l.mu.Lock()
			defer l.mu.Unlock()
			mntr := l.newContainerMounter(&l.root)
			ctx := l.k.SupervisorContext()
			creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
			mns, err := mntr.mountAll(ctx, creds, l.root.spec, l.root.conf, &l.root.procArgs)
			if err != nil {
				t.Fatalf("mountAll: %v", err)
			}

			root := mns.Root(ctx)
			defer root.DecRef(ctx)
			for _, p := range tc.expectedPaths {
				target := &vfs.PathOperation{
					Root:  root,
					Start: root,
					Path:  fspath.Parse(p),
				}

				if d, err := l.k.VFS().GetDentryAt(ctx, l.root.procArgs.Credentials, target, &vfs.GetDentryOptions{}); err != nil {
					t.Errorf("expected path %v to exist with spec %v, but got error %v", p, tc.spec, err)
				} else {
					d.DecRef(ctx)
				}
			}
		})
	}
}

type createMountPointTestCase struct {
	name string
	path string
	mode linux.FileMode
	fail bool
}

func TestCreateMountPoint(t *testing.T) {
	createMountPointTestCases := []createMountPointTestCase{
		{
			name: "File",
			path: "/test/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "Directory",
			path: "/test/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "FileWithIntDirs",
			path: "/test/a/b/c/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "DirectoryWithIntDirs",
			path: "/test/d/e/f/g/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "ExistingFile",
			path: "/test/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "ExistingDirectory",
			path: "/test/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "DirVSFile",
			path: "/test/test-file",
			mode: linux.ModeDirectory,
			fail: true,
		},
		{
			name: "FileVSDir",
			path: "/test/test-dir",
			mode: linux.ModeRegular,
			fail: true,
		},
	}

	spec := testSpec()
	spec.Root = &specs.Root{
		Path: os.TempDir(),
	}
	spec.Mounts = append(spec.Mounts, specs.Mount{
		Destination: "/test",
		Type:        "tmpfs",
	})

	t.Logf("Using root: %q", spec.Root.Path)
	l, loaderCleanup, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	defer l.Destroy()
	defer loaderCleanup()

	l.mu.Lock()
	defer l.mu.Unlock()
	mntr := l.newContainerMounter(&l.root)
	ctx := l.k.SupervisorContext()
	creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
	mns, err := mntr.mountAll(ctx, creds, l.root.spec, l.root.conf, &l.root.procArgs)
	if err != nil {
		t.Fatalf("mountAll: %v", err)
	}

	root := mns.Root(ctx)
	defer root.DecRef(ctx)

	for _, tc := range createMountPointTestCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := mntr.makeMountPoint(ctx, creds, mns, tc.path, tc.mode); err != nil {
				if tc.fail {
					return
				}
				t.Fatalf("makeMountPoint failed: %v", err)
			} else {
				if tc.fail {
					t.Fatalf("makeMountPoint doesn't fail")
				}
			}
			target := &vfs.PathOperation{
				Root:  root,
				Start: root,
				Path:  fspath.Parse(tc.path),
			}

			if mode, err := mntr.getPathMode(ctx, creds, target); err != nil {
				t.Errorf("expected path %v, but got error %v", tc.path, err)
			} else {
				if mode.IsDir() != tc.mode.IsDir() {
					t.Errorf("path mode %v doesn't match the mount mode %v", mode, tc.mode)
				}
			}
		})
	}
}

func TestMain(m *testing.M) {
	cpuid.Initialize()
	seccheck.Initialize()
	os.Exit(m.Run())
}

func TestNetworkConfig(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	// We aren't going to wait on this application, so the control server
	// needs to be shut down manually.
	defer l.ctrl.srv.Stop(time.Hour)

	go func() {
		l.WaitForStartSignal()
		l.ctrl.manager.startResultChan <- nil
	}()

	args := &CreateLinksAndRoutesArgs{
		LoopbackLinks: []LoopbackLink{
			{
				Name: "lo",
				Addresses: []IPWithPrefix{
					{Address: net.IP("\x7f\x00\x00\x01"), PrefixLen: 8},
				},
				Routes: []Route{
					{
						Destination: net.IPNet{
							IP:   net.IP{127, 0, 0, 0},
							Mask: net.IPMask{255, 0, 0, 0},
						},
					},
				},
			},
		},
	}
	if err := l.ctrl.manager.SetNetworkArgs(args, nil); err != nil {
		t.Errorf("error calling SetNetworkConfig: %v", err)
	}
	var networkArgs CreateLinksAndRoutesArgs
	if err := l.ctrl.manager.GetNetworkConfig(nil, &networkArgs); err != nil {
		t.Errorf("error calling NetworkConfig: %v", err)
	}
	if diff := cmp.Diff(networkArgs.LoopbackLinks, args.LoopbackLinks); diff != "" {
		t.Errorf("Network config content mismatch (-want +got):\n%s", diff)
	}
}

func TestSignalUnkillablePolicyMapping(t *testing.T) {
	for _, tc := range []struct {
		confPolicy   config.SignalUnkillablePolicy
		kernelPolicy kernel.SignalUnkillablePolicy
	}{
		{config.SignalUnkillableNone, kernel.SignalUnkillableNone},
		{config.SignalUnkillableLinux, kernel.SignalUnkillableLinux},
		{config.SignalUnkillablePolicy(-1), kernel.SignalUnkillableNone},
	} {
		if got := signalUnkillablePolicy(tc.confPolicy); got != tc.kernelPolicy {
			t.Errorf("signalUnkillablePolicy(%v) = %v, want %v", tc.confPolicy, got, tc.kernelPolicy)
		}
	}
}

func TestNewOOMKillerUnlimitedSandboxAndHostPressure(t *testing.T) {
	origMin := usage.MinimumTotalMemoryBytes
	origMax := usage.MaximumTotalMemoryBytes
	t.Cleanup(func() {
		usage.MinimumTotalMemoryBytes = origMin
		usage.MaximumTotalMemoryBytes = origMax
	})

	// Simulate an unlimited sandbox on a 16 GiB host: --total-memory sets
	// usage.MaximumTotalMemoryBytes = 16 GiB, while SandboxMemLimit == 0.
	const hostMem = 16 << 30
	usage.MinimumTotalMemoryBytes = hostMem
	usage.MaximumTotalMemoryBytes = hostMem

	t.Run("sandbox-only threshold stays disabled when sandboxMemLimit is 0", func(t *testing.T) {
		conf := testConfig()
		conf.GuestOOMThresholdPct = 50
		oom := newOOMKiller(nil, conf, 0 /* sandboxMemLimit */, nil, nil)
		if oom == nil {
			t.Fatalf("expected inert OOMKiller (ready for live UpdateMemoryLimit), got nil")
		}
		defer oom.Close()
		lim, thresh, emerg, mfTrig := oom.Thresholds()
		if lim != 0 || thresh != 0 || emerg != 0 || mfTrig != 0 {
			t.Fatalf("Thresholds() = (%d, %d, %d, %d), want all 0 for unlimited sandbox", lim, thresh, emerg, mfTrig)
		}
		oom.Start()
		if oom.Running() {
			t.Fatalf("OOMKiller started monitoring despite unlimited sandbox and no host-pressure config")
		}
	})

	t.Run("host-pressure monitoring remains active on unlimited sandbox", func(t *testing.T) {
		meminfoPath := filepath.Join(t.TempDir(), "meminfo")
		if err := os.WriteFile(meminfoPath, []byte("MemTotal:       16777216 kB\nMemAvailable:    8388608 kB\n"), 0644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		meminfoFD, err := fd.Open(meminfoPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("fd.Open: %v", err)
		}
		conf := testConfig()
		conf.GuestOOMThresholdPct = 50
		conf.GuestOOMHostThresholdPct = 90
		oom := newOOMKiller(nil, conf, 0 /* sandboxMemLimit */, meminfoFD, nil)
		if oom == nil {
			t.Fatalf("newOOMKiller returned nil, want active host-pressure monitor")
		}
		defer oom.Close()
		lim, thresh, _, _ := oom.Thresholds()
		if lim != 0 || thresh != 0 {
			t.Fatalf("sandbox threshold = (%d, %d), want (0, 0) for unlimited sandbox", lim, thresh)
		}
		oom.Start()
		if !oom.Running() {
			t.Fatalf("OOMKiller did not start host-pressure monitoring on unlimited sandbox")
		}
	})
}

func TestControllerUpdateMemoryLimitRefreshesOOMKiller(t *testing.T) {
	conf := testConfig()
	conf.GuestOOMThresholdPct = 90
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "60"}

	l, cleanup, err := createLoaderWithArgs(conf, spec, func(a *Args) {
		a.TotalMem = 2 << 30
		a.SandboxMemLimit = 2 << 30
	})
	if err != nil {
		t.Fatalf("createLoaderWithArgs: %v", err)
	}
	defer cleanup()
	defer l.Destroy()

	go func() {
		<-l.ctrl.manager.startResultChan
	}()
	if err := l.Run(); err != nil {
		t.Fatalf("l.Run: %v", err)
	}
	defer func() {
		l.k.Kill(linux.WaitStatusExit(0))
		l.WaitExit()
	}()

	// Initial 2 GiB @ 90%.
	wantLim, wantThresh, wantEmerg, wantMF := uint64(2<<30), uint64(0), uint64(0), uint64(0)
	wantThresh, wantEmerg, wantMF = oomkiller.ComputeThresholds(wantLim, 90)
	gotLim, gotThresh, gotEmerg, gotMF := l.oomKiller.Thresholds()
	if gotLim != wantLim || gotThresh != wantThresh || gotEmerg != wantEmerg || gotMF != wantMF {
		t.Fatalf("initial Thresholds() = (%d,%d,%d,%d), want (%d,%d,%d,%d)",
			gotLim, gotThresh, gotEmerg, gotMF, wantLim, wantThresh, wantEmerg, wantMF)
	}

	// Raise 2 GiB -> 4 GiB.
	if err := l.ctrl.manager.UpdateMemoryLimit(&UpdateMemoryLimitArgs{MemoryLimitBytes: 4 << 30}, nil); err != nil {
		t.Fatalf("UpdateMemoryLimit(4 GiB): %v", err)
	}
	wantLim = 4 << 30
	wantThresh, wantEmerg, wantMF = oomkiller.ComputeThresholds(wantLim, 90)
	gotLim, gotThresh, gotEmerg, gotMF = l.oomKiller.Thresholds()
	if gotLim != wantLim || gotThresh != wantThresh || gotEmerg != wantEmerg || gotMF != wantMF {
		t.Fatalf("raised Thresholds() = (%d,%d,%d,%d), want (%d,%d,%d,%d)",
			gotLim, gotThresh, gotEmerg, gotMF, wantLim, wantThresh, wantEmerg, wantMF)
	}

	// Lower 4 GiB -> 1 GiB.
	if err := l.ctrl.manager.UpdateMemoryLimit(&UpdateMemoryLimitArgs{MemoryLimitBytes: 1 << 30}, nil); err != nil {
		t.Fatalf("UpdateMemoryLimit(1 GiB): %v", err)
	}
	wantLim = 1 << 30
	wantThresh, wantEmerg, wantMF = oomkiller.ComputeThresholds(wantLim, 90)
	gotLim, gotThresh, gotEmerg, gotMF = l.oomKiller.Thresholds()
	if gotLim != wantLim || gotThresh != wantThresh || gotEmerg != wantEmerg || gotMF != wantMF {
		t.Fatalf("lowered Thresholds() = (%d,%d,%d,%d), want (%d,%d,%d,%d)",
			gotLim, gotThresh, gotEmerg, gotMF, wantLim, wantThresh, wantEmerg, wantMF)
	}

	// Updating the memory limit while a checkpoint save is in progress must
	// refresh thresholds without restarting the stopped OOM killer mid-save.
	l.mu.Lock()
	l.saving = true
	l.mu.Unlock()
	l.oomKiller.Stop()
	if err := l.ctrl.manager.UpdateMemoryLimit(&UpdateMemoryLimitArgs{MemoryLimitBytes: 3 << 30}, nil); err != nil {
		t.Fatalf("UpdateMemoryLimit(3 GiB during save): %v", err)
	}
	if l.oomKiller.Running() {
		t.Fatalf("OOMKiller restarted during active checkpoint save")
	}
	gotLim, _, _, _ = l.oomKiller.Thresholds()
	if gotLim != 3<<30 {
		t.Fatalf("Thresholds() limit during save = %d, want %d", gotLim, uint64(3<<30))
	}
	l.mu.Lock()
	l.saving = false
	l.mu.Unlock()
}

func TestSnapshotProcessesPreservesParentLinksThroughProtectedLauncher(t *testing.T) {
	conf := testConfig()
	conf.GuestOOMThresholdPct = 90
	spec := testSpec()
	// Build a 4-level process tree:
	// PID 1 (init) -> agent -> launcher -> tool (sleep 60).
	// Trailing "; true" prevents shell exec-elimination of intermediate levels.
	spec.Process.Args = []string{"/bin/sh", "-c", `/bin/sh -c '(/bin/sleep 60; true) & wait; true' & wait; true`}

	const sandboxLimit = 128 << 20 // 128 MiB
	l, cleanup, err := createLoaderWithArgs(conf, spec, func(a *Args) {
		a.TotalMem = sandboxLimit
		a.SandboxMemLimit = sandboxLimit
	})
	if err != nil {
		t.Fatalf("createLoaderWithArgs: %v", err)
	}
	defer cleanup()
	defer l.Destroy()

	go func() {
		<-l.ctrl.manager.startResultChan
	}()
	if err := l.Run(); err != nil {
		t.Fatalf("l.Run: %v", err)
	}
	defer func() {
		l.k.Kill(linux.WaitStatusExit(0))
		l.WaitExit()
	}()
	// Stop background OOM loop so we inspect snapshots deterministically.
	l.oomKiller.Stop()

	// Wait until the 4-level tree init -> agent -> launcher -> tool is alive.
	var (
		agentTG    *kernel.ThreadGroup
		launcherTG *kernel.ThreadGroup
		toolTG     *kernel.ThreadGroup
		agentPID   kernel.ThreadID
		launcherID kernel.ThreadID
		toolPID    kernel.ThreadID
	)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		rootNS := l.k.TaskSet().Root
		tgs := rootNS.ThreadGroups()
		tgByPID := make(map[kernel.ThreadID]*kernel.ThreadGroup, len(tgs))
		parentByPID := make(map[kernel.ThreadID]kernel.ThreadID, len(tgs))
		for _, tg := range tgs {
			pid := rootNS.IDOfThreadGroup(tg)
			if pid <= 0 || tg.Leader() == nil {
				continue
			}
			tgByPID[pid] = tg
			if p := tg.Leader().Parent(); p != nil {
				parentByPID[pid] = p.TGIDInRoot()
			}
		}
		for pid, tg := range tgByPID {
			if tg.Leader().Name() != "sleep" {
				continue
			}
			p1 := parentByPID[pid] // launcher
			p2 := parentByPID[p1]  // agent
			p3 := parentByPID[p2]  // init (PID 1)
			if p1 > 1 && p2 > 1 && p3 == 1 && tgByPID[p1] != nil && tgByPID[p2] != nil {
				toolTG, toolPID = tg, pid
				launcherTG, launcherID = tgByPID[p1], p1
				agentTG, agentPID = tgByPID[p2], p2
				break
			}
		}
		if toolTG != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if toolTG == nil {
		t.Fatalf("timed out waiting for init -> agent -> launcher -> tool process tree")
	}

	// Commit real MemoryFile pages so agent has larger RSS than tool while
	// remaining below half of sandboxLimit (16 MiB vs 8 MiB under 128 MiB).
	allocAnon := func(tg *kernel.ThreadGroup, size uint64) {
		ctx := l.k.SupervisorContext()
		var m = tg.Leader().MemoryManager()
		if m == nil || !m.IncUsers() {
			t.Fatalf("no live MemoryManager for pid %d", tg.ID())
		}
		defer m.DecUsers(ctx)
		addr, err := m.MMap(ctx, memmap.MMapOpts{
			Length:   size,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			t.Fatalf("MMap(%d): %v", size, err)
		}
		page := bytes.Repeat([]byte{1}, hostarch.PageSize)
		for off := uint64(0); off < size; off += hostarch.PageSize {
			if _, err := m.CopyOut(ctx, addr+hostarch.Addr(off), page, usermem.IOOpts{}); err != nil {
				t.Fatalf("CopyOut: %v", err)
			}
		}
	}
	allocAnon(agentTG, 16<<20)
	allocAnon(toolTG, 8<<20)

	// Case 1: unprotected launcher (oom_score_adj = 0) -> tool is selected.
	if err := launcherTG.Leader().SetOOMScoreAdj(0); err != nil {
		t.Fatalf("launcher SetOOMScoreAdj(0): %v", err)
	}
	procsUnprot := l.oomKiller.SnapshotProcesses()
	victimUnprot, _, ok := oomkiller.SelectVictim(procsUnprot, sandboxLimit)
	if !ok || victimUnprot.PID != toolPID {
		t.Fatalf("unprotected launcher: SelectVictim picked pid=%d (ok=%v), want tool pid=%d (agent=%d launcher=%d)",
			victimUnprot.PID, ok, toolPID, agentPID, launcherID)
	}

	// Case 2: protected launcher (oom_score_adj = -1000) -> snapshot retains
	// launcher's parent link to agent while excluding it from scoring, so tool
	// is STILL selected instead of agent.
	if err := launcherTG.Leader().SetOOMScoreAdj(oomkiller.OOMScoreAdjMin); err != nil {
		t.Fatalf("launcher SetOOMScoreAdj(-1000): %v", err)
	}
	procsProt := l.oomKiller.SnapshotProcesses()
	foundLauncherLink := false
	for _, p := range procsProt {
		if p.PID == launcherID {
			foundLauncherLink = true
			if p.ParentPID != agentPID {
				t.Errorf("protected launcher ParentPID = %d, want agent pid=%d", p.ParentPID, agentPID)
			}
			if p.OOMScoreAdj != oomkiller.OOMScoreAdjMin {
				t.Errorf("protected launcher OOMScoreAdj = %d, want %d", p.OOMScoreAdj, oomkiller.OOMScoreAdjMin)
			}
			if _, eligible := oomkiller.BadnessScore(p, sandboxLimit); eligible {
				t.Errorf("protected launcher should not be eligible for OOM scoring")
			}
		}
	}
	if !foundLauncherLink {
		t.Fatalf("SnapshotProcesses dropped protected launcher pid=%d", launcherID)
	}
	victimProt, _, ok := oomkiller.SelectVictim(procsProt, sandboxLimit)
	if !ok || victimProt.PID != toolPID {
		t.Fatalf("protected launcher: SelectVictim picked pid=%d (ok=%v), want tool pid=%d (agent=%d launcher=%d)",
			victimProt.PID, ok, toolPID, agentPID, launcherID)
	}
}

func TestSaveWithOptsFailedPreSaveRestartsOOMKiller(t *testing.T) {
	conf := testConfig()
	conf.GuestOOMThresholdPct = 90
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sh", "-c", "/bin/sleep 60 & exec /bin/sleep 120"}

	l, cleanup, err := createLoaderWithArgs(conf, spec, func(a *Args) {
		a.TotalMem = 512 << 20
		a.SandboxMemLimit = 512 << 20
	})
	if err != nil {
		t.Fatalf("createLoaderWithArgs: %v", err)
	}
	defer cleanup()
	defer l.Destroy()

	go func() {
		<-l.ctrl.manager.startResultChan
	}()
	if err := l.Run(); err != nil {
		t.Fatalf("l.Run: %v", err)
	}
	defer func() {
		l.k.Kill(linux.WaitStatusExit(0))
		l.WaitExit()
	}()

	// Wait for child sleep process to start.
	var childTG *kernel.ThreadGroup
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, tg := range l.k.TaskSet().Root.ThreadGroups() {
			if tg != l.k.GlobalInit() && tg.Leader() != nil && tg.Leader().Name() == "sleep" {
				childTG = tg
				break
			}
		}
		if childTG != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childTG == nil {
		t.Fatalf("timed out waiting for child sleep process")
	}
	if !l.oomKiller.Running() {
		t.Fatalf("OOMKiller is not running before checkpoint")
	}

	// Attempt a checkpoint with default Resume=false and a failing pre-save
	// hook (/bin/false). Pre-save fails before SaveOpts.Save reaches
	// Kernel.Kill, so the sandbox remains live and OOM monitoring must restart.
	saveErr := l.saveWithOpts(
		&state.SaveOpts{Resume: false},
		&control.SaveRestoreExecOpts{Argv: "/bin/false", Timeout: 10 * time.Second},
	)
	if saveErr == nil {
		t.Fatalf("saveWithOpts unexpectedly succeeded with /bin/false pre-save hook")
	}
	if l.k.TaskSet().IsExiting() {
		t.Fatalf("sandbox kernel is exiting after failed pre-save hook, want live sandbox")
	}
	if !l.oomKiller.Running() {
		t.Fatalf("OOMKiller did not restart after failed pre-save hook left sandbox running")
	}

	// Verify the restarted OOM killer detects subsequent memory pressure by
	// lowering the sandbox memory limit below current resident usage and
	// confirming the child sleep process is terminated with SIGKILL while PID 1
	// remains alive.
	l.updateMemoryLimit(1 << 20) // 1 MiB -> threshold ~921 KiB, well below Sentry+child usage.
	killDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(killDeadline) {
		if !childTG.HasNonExitingTasks() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childTG.HasNonExitingTasks() {
		t.Fatalf("restarted OOMKiller did not detect subsequent pressure and kill child sleep process")
	}
	if l.k.TaskSet().IsExiting() {
		t.Fatalf("PID 1 / sandbox exited unexpectedly; expected only child process to be OOM-killed")
	}
}

func TestSystrapLargeGoferMappingTouchOnePageVsCommittedAnon(t *testing.T) {
	// Regression test for direct host-FD Gofer mapping inflation on systrap:
	// touching the first page of a large read-only Gofer mapping inflates
	// mm.curRSS and usage.MemoryAccounting.Mapped across the entire optional
	// range, yet must NOT trigger SIGKILL when actual host sandbox memory
	// stays below threshold. Genuinely committed anonymous memory above the
	// threshold must still trigger Guest OOM protection.
	const (
		sandboxLimit = uint64(256 << 20) // 256 MiB -> 90% threshold ~230 MiB
		bigFileSize  = uint64(256 << 20)
	)
	tmpDir := t.TempDir()
	bigPath := filepath.Join(tmpDir, "big.bin")
	bigFile, err := os.Create(bigPath)
	if err != nil {
		t.Fatalf("os.Create(%s): %v", bigPath, err)
	}
	if _, err := bigFile.WriteAt([]byte("HELLO_GOFER_MMAP"), 0); err != nil {
		bigFile.Close()
		t.Fatalf("WriteAt: %v", err)
	}
	if err := bigFile.Truncate(int64(bigFileSize)); err != nil {
		bigFile.Close()
		t.Fatalf("Truncate: %v", err)
	}
	bigFile.Close()

	// Simulated host cgroup memory.stat reflecting that only ~1 page of the
	// 256 MiB Gofer mapping was actually faulted in on the host.
	memstatPath := filepath.Join(tmpDir, "memory.stat")
	if err := os.WriteFile(memstatPath, []byte("anon 33554432\nfile 4194304\nshmem 4194304\nfile_mapped 4198400\n"), 0644); err != nil {
		t.Fatalf("WriteFile(memory.stat): %v", err)
	}
	memstatFD, err := fd.Open(memstatPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("fd.Open(memory.stat): %v", err)
	}

	conf := testConfig()
	conf.Platform = "systrap"
	conf.GuestOOMThresholdPct = 90
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sh", "-c", "/bin/sleep 60 & exec /bin/sleep 120"}

	l, cleanup, err := createLoaderWithArgs(conf, spec, func(a *Args) {
		a.TotalMem = sandboxLimit
		a.SandboxMemLimit = sandboxLimit
		a.CgroupMemstatFD = memstatFD
	})
	if err != nil {
		t.Fatalf("createLoaderWithArgs: %v", err)
	}
	defer cleanup()
	defer l.Destroy()

	go func() {
		<-l.ctrl.manager.startResultChan
	}()
	if err := l.Run(); err != nil {
		t.Fatalf("l.Run: %v", err)
	}
	defer func() {
		l.k.Kill(linux.WaitStatusExit(0))
		l.WaitExit()
	}()

	// Wait for the non-init child sleep worker to start.
	var childTG *kernel.ThreadGroup
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, tg := range l.k.TaskSet().Root.ThreadGroups() {
			if tg != l.k.GlobalInit() && tg.Leader() != nil && tg.Leader().Name() == "sleep" {
				childTG = tg
				break
			}
		}
		if childTG != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childTG == nil {
		t.Fatalf("timed out waiting for child sleep process")
	}

	// Open big.bin through the sandbox's real Gofer VFS and map the entire
	// 256 MiB read-only into the child's address space, then touch only page 0.
	ctx := l.k.SupervisorContext()
	leader := childTG.Leader()
	mntns := leader.MountNamespace()
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	pop := &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(bigPath),
	}
	vfd, err := l.k.VFS().OpenAt(ctx, leader.Credentials(), pop, &vfs.OpenOptions{
		Flags: linux.O_RDONLY,
	})
	if err != nil {
		t.Fatalf("VFS().OpenAt(%s): %v", bigPath, err)
	}
	defer vfd.DecRef(ctx)

	m := leader.MemoryManager()
	if m == nil || !m.IncUsers() {
		t.Fatalf("no live MemoryManager for child")
	}
	mReleased := false
	defer func() {
		if !mReleased {
			m.DecUsers(ctx)
		}
	}()

	mmapOpts := memmap.MMapOpts{
		Length:   bigFileSize,
		Offset:   0,
		Private:  true,
		Perms:    hostarch.Read,
		MaxPerms: hostarch.Read,
	}
	if err := vfd.ConfigureMMap(ctx, &mmapOpts); err != nil {
		t.Fatalf("ConfigureMMap: %v", err)
	}
	mappedAddr, err := m.MMap(ctx, mmapOpts)
	if err != nil {
		t.Fatalf("MMap(256 MiB Gofer file): %v", err)
	}
	var firstByte [1]byte
	if _, err := m.CopyIn(ctx, mappedAddr, firstByte[:], usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyIn(first page): %v", err)
	}
	if firstByte[0] != 'H' {
		t.Fatalf("first byte = %q, want 'H'", firstByte[0])
	}

	// Confirm the direct host-FD Gofer path actually inflated Mapped and extRSS
	// across the full 256 MiB optional range.
	memSnap, _ := usage.MemoryAccounting.Copy()
	mfRSS, extRSS := m.ResidentSetSizeBreakdown()
	if memSnap.Mapped < bigFileSize {
		t.Fatalf("usage.MemoryAccounting.Mapped = %d, expected >= %d from Gofer host-FD translation", memSnap.Mapped, bigFileSize)
	}
	if extRSS < bigFileSize {
		t.Fatalf("extRSS = %d, expected >= %d from Gofer host-FD translation (mfRSS=%d)", extRSS, bigFileSize, mfRSS)
	}

	// Wait through several OOM polling intervals (50 ms each): child MUST stay alive.
	time.Sleep(350 * time.Millisecond)
	if !childTG.HasNonExitingTasks() {
		t.Fatalf("child process was falsely OOM-killed after touching 1 page of a 256 MiB Gofer mapping (Mapped=%d, mfRSS=%d, extRSS=%d)",
			memSnap.Mapped, mfRSS, extRSS)
	}

	// Now genuinely commit anonymous memory (~236 MiB > 90% of 256 MiB) in the
	// child process and verify Guest OOM protection DOES trigger and kills the
	// child while keeping PID 1 alive.
	const commitAnon = uint64(236 << 20)
	anonAddr, err := m.MMap(ctx, memmap.MMapOpts{
		Length:   commitAnon,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap(anon): %v", err)
	}
	one := []byte{1}
	for off := uint64(0); off < commitAnon; off += hostarch.PageSize {
		if _, err := m.CopyOut(ctx, anonAddr+hostarch.Addr(off), one, usermem.IOOpts{}); err != nil {
			// Child may already be dying once threshold is crossed mid-loop.
			break
		}
	}
	m.DecUsers(ctx)
	mReleased = true

	killDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(killDeadline) {
		if !childTG.HasNonExitingTasks() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childTG.HasNonExitingTasks() {
		t.Fatalf("child process was NOT killed after genuinely committing %d MiB anonymous memory under %d MiB limit",
			commitAnon>>20, sandboxLimit>>20)
	}
	if l.k.TaskSet().IsExiting() {
		t.Fatalf("PID 1 / sandbox exited unexpectedly; expected only anonymous-allocating child to be OOM-killed")
	}
}
