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
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"

	"golang.org/x/sys/unix"
)

// HostMemInfo captures a snapshot of host memory usage parsed from
// /proc/meminfo.
type HostMemInfo struct {
	// TotalBytes is host MemTotal in bytes.
	TotalBytes uint64

	// AvailableBytes is host MemAvailable in bytes (or fallback
	// MemFree + Buffers + Cached when MemAvailable is absent), clamped to
	// TotalBytes.
	AvailableBytes uint64

	// UsedBytes is TotalBytes - AvailableBytes.
	UsedBytes uint64
}

var (
	errNoHostMeminfoFD = errors.New("host meminfo fd is unavailable")

	keyMemTotal     = []byte("MemTotal:")
	keyMemAvailable = []byte("MemAvailable:")
	keyMemFree      = []byte("MemFree:")
	keyBuffers      = []byte("Buffers:")
	keyCached       = []byte("Cached:")
	unitKB          = []byte("kB")
)

// ParseMemInfo parses host memory statistics from /proc/meminfo contents
// without heap allocations.
//
// It prefers MemAvailable when present and falls back to
// MemFree + Buffers + Cached when MemAvailable is absent. If available memory
// exceeds MemTotal, AvailableBytes is clamped to TotalBytes so UsedBytes is 0.
func ParseMemInfo(data []byte) (HostMemInfo, error) {
	var (
		totalBytes   uint64
		availBytes   uint64
		freeBytes    uint64
		buffersBytes uint64
		cachedBytes  uint64
		hasTotal     bool
		hasAvailable bool
		hasFree      bool
		hasBuffers   bool
		hasCached    bool
	)

	rem := data
	for len(rem) > 0 {
		var line []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			line = rem[:idx]
			rem = rem[idx+1:]
		} else {
			line = rem
			rem = nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			continue
		}

		switch {
		case bytes.HasPrefix(line, keyMemTotal):
			v, err := parseMemInfoValue(line[len(keyMemTotal):])
			if err != nil {
				return HostMemInfo{}, fmt.Errorf("malformed MemTotal line: %w", err)
			}
			totalBytes = v
			hasTotal = true
		case bytes.HasPrefix(line, keyMemAvailable):
			v, err := parseMemInfoValue(line[len(keyMemAvailable):])
			if err != nil {
				return HostMemInfo{}, fmt.Errorf("malformed MemAvailable line: %w", err)
			}
			availBytes = v
			hasAvailable = true
		case bytes.HasPrefix(line, keyMemFree):
			v, err := parseMemInfoValue(line[len(keyMemFree):])
			if err != nil {
				return HostMemInfo{}, fmt.Errorf("malformed MemFree line: %w", err)
			}
			freeBytes = v
			hasFree = true
		case bytes.HasPrefix(line, keyBuffers):
			v, err := parseMemInfoValue(line[len(keyBuffers):])
			if err != nil {
				return HostMemInfo{}, fmt.Errorf("malformed Buffers line: %w", err)
			}
			buffersBytes = v
			hasBuffers = true
		case bytes.HasPrefix(line, keyCached):
			v, err := parseMemInfoValue(line[len(keyCached):])
			if err != nil {
				return HostMemInfo{}, fmt.Errorf("malformed Cached line: %w", err)
			}
			cachedBytes = v
			hasCached = true
		}

		// Modern Linux kernels place MemTotal and MemAvailable in the first
		// three lines; stop scanning as soon as both are found.
		if hasTotal && hasAvailable {
			break
		}
	}

	if !hasTotal || totalBytes == 0 {
		return HostMemInfo{}, errors.New("malformed /proc/meminfo: MemTotal missing or zero")
	}

	if !hasAvailable {
		if !hasFree {
			return HostMemInfo{}, errors.New("malformed /proc/meminfo: neither MemAvailable nor MemFree found")
		}
		availBytes = freeBytes
		if hasBuffers {
			availBytes = saturatingAddUint64(availBytes, buffersBytes)
		}
		if hasCached {
			availBytes = saturatingAddUint64(availBytes, cachedBytes)
		}
	}

	if availBytes > totalBytes {
		availBytes = totalBytes
	}

	return HostMemInfo{
		TotalBytes:     totalBytes,
		AvailableBytes: availBytes,
		UsedBytes:      totalBytes - availBytes,
	}, nil
}

// parseMemInfoValue parses `<whitespace><uint64>[<whitespace>kB]<whitespace>`
// into bytes without heap allocations.
func parseMemInfoValue(b []byte) (uint64, error) {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	start := i
	var val uint64
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		d := uint64(b[i] - '0')
		if val > (math.MaxUint64-d)/10 {
			return 0, errors.New("value overflows uint64")
		}
		val = val*10 + d
		i++
	}
	if i == start {
		return 0, errors.New("missing numeric value")
	}
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	unitStart := i
	for i < len(b) && b[i] != ' ' && b[i] != '\t' {
		i++
	}
	unit := b[unitStart:i]
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	if i != len(b) {
		return 0, errors.New("unexpected trailing tokens")
	}
	if len(unit) == 0 {
		return val, nil
	}
	if bytes.Equal(unit, unitKB) {
		if val > math.MaxUint64/1024 {
			return 0, errors.New("kB value overflows uint64")
		}
		return val * 1024, nil
	}
	return 0, fmt.Errorf("unknown unit %q", string(unit))
}

// readMemInfoFD reads host /proc/meminfo from offset 0 into buf using pread64
// (which is permitted under sentry seccomp filters on all architectures) and
// parses the resulting memory statistics.
func readMemInfoFD(fdNum int, buf []byte) (HostMemInfo, error) {
	if fdNum < 0 {
		return HostMemInfo{}, errors.New("invalid host meminfo fd")
	}
	if len(buf) == 0 {
		return HostMemInfo{}, errors.New("empty meminfo read buffer")
	}
	total := 0
	for total < len(buf) {
		n, err := unix.Pread(fdNum, buf[total:], int64(total))
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return HostMemInfo{}, err
		}
		if n == 0 {
			break
		}
		total += n
	}
	if total == 0 {
		return HostMemInfo{}, io.EOF
	}
	return ParseMemInfo(buf[:total])
}

// hostUsageMeetsThreshold reports whether floor(used * 100 / total) >= thresholdPct
// without uint64 overflow.
func hostUsageMeetsThreshold(used, total uint64, thresholdPct int) bool {
	if total == 0 || thresholdPct <= 0 || thresholdPct >= 100 {
		return false
	}
	if used >= total {
		return true
	}
	uhi, ulo := bits.Mul64(used, 100)
	thi, tlo := bits.Mul64(total, uint64(thresholdPct))
	return uhi > thi || (uhi == thi && ulo >= tlo)
}

// hostUsageMeetsEmergency reports whether host usage has crossed the emergency
// escalation mark sitting halfway between thresholdPct and 100% (evaluated in
// basis points so even thresholdPct=99 yields a distinct 99.5% emergency mark).
func hostUsageMeetsEmergency(used, total uint64, thresholdPct int) bool {
	if total == 0 || thresholdPct <= 0 || thresholdPct >= 100 {
		return false
	}
	if used >= total {
		return true
	}
	thresholdBps := uint64(thresholdPct) * 100
	emergencyBps := thresholdBps + (10000-thresholdBps)/2
	uhi, ulo := bits.Mul64(used, 10000)
	ehi, elo := bits.Mul64(total, emergencyBps)
	return uhi > ehi || (uhi == ehi && ulo >= elo)
}

// usagePercent returns floor(used * 100 / total) clamped to [0, 100] without
// uint64 overflow.
func usagePercent(used, total uint64) uint64 {
	if total == 0 {
		return 0
	}
	if used >= total {
		return 100
	}
	hi, lo := bits.Mul64(used, 100)
	q, _ := bits.Div64(hi, lo, total)
	return q
}

func saturatingAddUint64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}
