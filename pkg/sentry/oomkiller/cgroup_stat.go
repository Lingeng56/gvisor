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

const (
	// cgroupMemstatReadBufSize is the reusable buffer size for pread64 on host
	// cgroup memory.stat files (typically ~1-2 KiB on cgroup v1/v2).
	cgroupMemstatReadBufSize = 8192
)

// CgroupMemStat captures actual host memory statistics parsed from a sandbox's
// cgroup v1 or v2 memory.stat file without heap allocations.
type CgroupMemStat struct {
	// AnonBytes is anonymous memory charged to the cgroup (cgroup v2 "anon",
	// cgroup v1 "total_rss"/"rss").
	AnonBytes uint64

	// FileBytes is total page cache charged to the cgroup including shmem
	// (cgroup v2 "file", cgroup v1 "total_cache"/"cache").
	FileBytes uint64

	// ShmemBytes is tmpfs/memfd shmem memory charged to the cgroup (cgroup v2
	// "shmem", cgroup v1 "total_shmem"/"shmem").
	ShmemBytes uint64

	// FileMappedBytes is host-mapped file/shmem PTE memory charged to the
	// cgroup (cgroup v2 "file_mapped", cgroup v1 "total_mapped_file"/"mapped_file").
	FileMappedBytes uint64

	// InactiveFileBytes is inactive clean page cache charged to the cgroup
	// (cgroup v2 "inactive_file", cgroup v1 "total_inactive_file"/"inactive_file").
	InactiveFileBytes uint64

	// FileDirtyBytes is dirty and writeback file pages charged to the cgroup
	// (cgroup v2 "file_dirty"+"file_writeback", cgroup v1
	// "total_dirty"+"total_writeback" / "dirty"+"writeback").
	FileDirtyBytes uint64

	// HasFileMapped reports whether a file_mapped / mapped_file field was
	// present in the parsed memory.stat snapshot.
	HasFileMapped bool
}

// ActiveOrPinnedFileBytes returns the non-reclaimable or actively-faulted file
// cache portion of s (excluding clean inactive page cache from buffered I/O,
// while preserving shmem and dirty/writeback file pages).
func (s CgroupMemStat) ActiveOrPinnedFileBytes() uint64 {
	activeFile := saturatingSubUint64(s.FileBytes, s.InactiveFileBytes)
	pinnedFile := saturatingAddUint64(s.ShmemBytes, s.FileDirtyBytes)
	if pinnedFile > s.FileBytes {
		pinnedFile = s.FileBytes
	}
	if pinnedFile > activeFile {
		return pinnedFile
	}
	return activeFile
}

// WorkingSetBytes returns the cgroup's actual working-set memory usage in bytes
// (anonymous memory plus active/pinned file cache).
func (s CgroupMemStat) WorkingSetBytes() uint64 {
	return saturatingAddUint64(s.AnonBytes, s.ActiveOrPinnedFileBytes())
}

var (
	errNoCgroupMemstatFD = errors.New("cgroup memory.stat fd is unavailable")

	statKeyAnon              = []byte("anon ")
	statKeyFile              = []byte("file ")
	statKeyShmem             = []byte("shmem ")
	statKeyFileMapped        = []byte("file_mapped ")
	statKeyInactiveFile      = []byte("inactive_file ")
	statKeyFileDirty         = []byte("file_dirty ")
	statKeyFileWriteback     = []byte("file_writeback ")
	statKeyRSS               = []byte("rss ")
	statKeyTotalRSS          = []byte("total_rss ")
	statKeyCache             = []byte("cache ")
	statKeyTotalCache        = []byte("total_cache ")
	statKeyTotalShmem        = []byte("total_shmem ")
	statKeyMappedFile        = []byte("mapped_file ")
	statKeyTotalMappedFile   = []byte("total_mapped_file ")
	statKeyTotalInactiveFile = []byte("total_inactive_file ")
	statKeyDirty             = []byte("dirty ")
	statKeyTotalDirty        = []byte("total_dirty ")
	statKeyWriteback         = []byte("writeback ")
	statKeyTotalWriteback    = []byte("total_writeback ")
)

// ParseCgroupMemStat parses a host cgroup v1 or v2 memory.stat file without
// heap allocations. For cgroup v1 files that contain both local and
// hierarchical (total_*) counters, the hierarchical total_* counters take
// precedence.
func ParseCgroupMemStat(data []byte) (CgroupMemStat, error) {
	var (
		st                  CgroupMemStat
		hasRecognized       bool
		hasTotalRSS         bool
		hasTotalCache       bool
		hasTotalShmem       bool
		hasTotalMapped      bool
		hasTotalInactive    bool
		hasTotalDirty       bool
		hasTotalWriteback   bool
		dirtyBytes          uint64
		writebackBytes      uint64
		totalDirtyBytes     uint64
		totalWritebackBytes uint64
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
		case bytes.HasPrefix(line, statKeyAnon):
			v, err := parseUint64Field(line[len(statKeyAnon):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed anon line: %w", err)
			}
			st.AnonBytes = v
			hasRecognized = true
		case bytes.HasPrefix(line, statKeyFile):
			v, err := parseUint64Field(line[len(statKeyFile):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed file line: %w", err)
			}
			st.FileBytes = v
			hasRecognized = true
		case bytes.HasPrefix(line, statKeyShmem):
			v, err := parseUint64Field(line[len(statKeyShmem):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed shmem line: %w", err)
			}
			if !hasTotalShmem {
				st.ShmemBytes = v
			}
		case bytes.HasPrefix(line, statKeyFileMapped):
			v, err := parseUint64Field(line[len(statKeyFileMapped):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed file_mapped line: %w", err)
			}
			st.FileMappedBytes = v
			st.HasFileMapped = true
		case bytes.HasPrefix(line, statKeyInactiveFile):
			v, err := parseUint64Field(line[len(statKeyInactiveFile):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed inactive_file line: %w", err)
			}
			if !hasTotalInactive {
				st.InactiveFileBytes = v
			}
		case bytes.HasPrefix(line, statKeyFileDirty):
			v, err := parseUint64Field(line[len(statKeyFileDirty):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed file_dirty line: %w", err)
			}
			dirtyBytes = v
		case bytes.HasPrefix(line, statKeyFileWriteback):
			v, err := parseUint64Field(line[len(statKeyFileWriteback):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed file_writeback line: %w", err)
			}
			writebackBytes = v
		case bytes.HasPrefix(line, statKeyTotalRSS):
			v, err := parseUint64Field(line[len(statKeyTotalRSS):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed total_rss line: %w", err)
			}
			st.AnonBytes = v
			hasTotalRSS = true
			hasRecognized = true
		case bytes.HasPrefix(line, statKeyRSS):
			v, err := parseUint64Field(line[len(statKeyRSS):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed rss line: %w", err)
			}
			if !hasTotalRSS {
				st.AnonBytes = v
			}
			hasRecognized = true
		case bytes.HasPrefix(line, statKeyTotalCache):
			v, err := parseUint64Field(line[len(statKeyTotalCache):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed total_cache line: %w", err)
			}
			st.FileBytes = v
			hasTotalCache = true
			hasRecognized = true
		case bytes.HasPrefix(line, statKeyCache):
			v, err := parseUint64Field(line[len(statKeyCache):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed cache line: %w", err)
			}
			if !hasTotalCache {
				st.FileBytes = v
			}
			hasRecognized = true
		case bytes.HasPrefix(line, statKeyTotalShmem):
			v, err := parseUint64Field(line[len(statKeyTotalShmem):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed total_shmem line: %w", err)
			}
			st.ShmemBytes = v
			hasTotalShmem = true
		case bytes.HasPrefix(line, statKeyTotalMappedFile):
			v, err := parseUint64Field(line[len(statKeyTotalMappedFile):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed total_mapped_file line: %w", err)
			}
			st.FileMappedBytes = v
			st.HasFileMapped = true
			hasTotalMapped = true
		case bytes.HasPrefix(line, statKeyMappedFile):
			v, err := parseUint64Field(line[len(statKeyMappedFile):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed mapped_file line: %w", err)
			}
			if !hasTotalMapped {
				st.FileMappedBytes = v
				st.HasFileMapped = true
			}
		case bytes.HasPrefix(line, statKeyTotalInactiveFile):
			v, err := parseUint64Field(line[len(statKeyTotalInactiveFile):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed total_inactive_file line: %w", err)
			}
			st.InactiveFileBytes = v
			hasTotalInactive = true
		case bytes.HasPrefix(line, statKeyTotalDirty):
			v, err := parseUint64Field(line[len(statKeyTotalDirty):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed total_dirty line: %w", err)
			}
			totalDirtyBytes = v
			hasTotalDirty = true
		case bytes.HasPrefix(line, statKeyDirty):
			v, err := parseUint64Field(line[len(statKeyDirty):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed dirty line: %w", err)
			}
			dirtyBytes = v
		case bytes.HasPrefix(line, statKeyTotalWriteback):
			v, err := parseUint64Field(line[len(statKeyTotalWriteback):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed total_writeback line: %w", err)
			}
			totalWritebackBytes = v
			hasTotalWriteback = true
		case bytes.HasPrefix(line, statKeyWriteback):
			v, err := parseUint64Field(line[len(statKeyWriteback):])
			if err != nil {
				return CgroupMemStat{}, fmt.Errorf("malformed writeback line: %w", err)
			}
			writebackBytes = v
		}
	}

	if !hasRecognized {
		return CgroupMemStat{}, errors.New("malformed memory.stat: missing recognized memory counters")
	}

	if hasTotalDirty {
		dirtyBytes = totalDirtyBytes
	}
	if hasTotalWriteback {
		writebackBytes = totalWritebackBytes
	}
	st.FileDirtyBytes = saturatingAddUint64(dirtyBytes, writebackBytes)
	return st, nil
}

func parseUint64Field(b []byte) (uint64, error) {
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
	if i != len(b) {
		return 0, errors.New("unexpected trailing tokens")
	}
	return val, nil
}

// readCgroupMemStatFD reads a host cgroup memory.stat file from offset 0 into
// buf using pread64 (seccomp-safe on all architectures) and parses it.
func readCgroupMemStatFD(fdNum int, buf []byte) (CgroupMemStat, error) {
	if fdNum < 0 {
		return CgroupMemStat{}, errors.New("invalid cgroup memory.stat fd")
	}
	if len(buf) == 0 {
		return CgroupMemStat{}, errors.New("empty cgroup memory.stat read buffer")
	}
	total := 0
	for total < len(buf) {
		n, err := unix.Pread(fdNum, buf[total:], int64(total))
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return CgroupMemStat{}, err
		}
		if n == 0 {
			break
		}
		total += n
	}
	if total == 0 {
		return CgroupMemStat{}, io.EOF
	}
	return ParseCgroupMemStat(buf[:total])
}

// verifyMappedBytes bounds usage.MemoryAccounting.Mapped against actual host
// cgroup memory consumption so sparse or untouched direct host-FD Gofer
// mappings (whose full optional translated range is charged to Mapped) do not
// inflate sandbox usage above actual host memory pressure.
func verifyMappedBytes(mfBytes, goBytes, rawMappedBytes uint64, st CgroupMemStat) uint64 {
	if rawMappedBytes == 0 {
		return 0
	}
	committedBytes := saturatingAddUint64(mfBytes, goBytes)
	workingSet := st.WorkingSetBytes()
	if workingSet <= committedBytes {
		return 0
	}
	verified := workingSet - committedBytes
	if verified > rawMappedBytes {
		verified = rawMappedBytes
	}
	// Host-FD file mappings are accounted as file cache rather than anonymous
	// memory, so verified mapped usage also cannot exceed active/pinned file
	// bytes beyond MemoryFile committed usage, nor cgroup file_mapped.
	fileExcess := saturatingSubUint64(st.ActiveOrPinnedFileBytes(), mfBytes)
	if verified > fileExcess {
		verified = fileExcess
	}
	if st.HasFileMapped && verified > st.FileMappedBytes {
		verified = st.FileMappedBytes
	}
	return verified
}

// effectiveProcessRSS computes a process's effective RSS for victim selection,
// preserving 100% of MemoryFile-backed pages (mfRSS) while discounting
// external host-FD file mappings (extRSS) proportionally to the host-verified
// fraction of usage.MemoryAccounting.Mapped.
func effectiveProcessRSS(mfRSS, extRSS, rawMapped, verifiedMapped uint64) uint64 {
	if extRSS == 0 || rawMapped == 0 || verifiedMapped == 0 {
		return mfRSS
	}
	if verifiedMapped >= rawMapped {
		return saturatingAddUint64(mfRSS, extRSS)
	}
	scaledExt := mulDivUint64(extRSS, verifiedMapped, rawMapped)
	if scaledExt > verifiedMapped {
		scaledExt = verifiedMapped
	}
	return saturatingAddUint64(mfRSS, scaledExt)
}

func saturatingSubUint64(a, b uint64) uint64 {
	if a <= b {
		return 0
	}
	return a - b
}

// mulDivUint64 computes floor(a * b / d) without uint64 intermediate overflow.
// Precondition: d > 0.
func mulDivUint64(a, b, d uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi >= d {
		return math.MaxUint64
	}
	q, _ := bits.Div64(hi, lo, d)
	return q
}
