package health

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ResourceSnapshot struct {
	MemAvailableMiB int64     `json:"mem_available_mib"`
	GoHeapAllocMiB  float64   `json:"go_heap_alloc_mib"`
	ProcessRSSMiB   int64     `json:"process_rss_mib"`
	TmpUsageBytes   int64     `json:"tmp_usage_bytes"`
	Goroutines      int       `json:"goroutines"`
	ClockSynced     bool      `json:"clock_synced"`
	PressureLevel   string    `json:"pressure_level"` // OK, PAUSE_PROBE, SAFE_MODE
	SampledAt       time.Time `json:"sampled_at"`
}

func SampleResources(tmpDir string, pauseMiB, safeModeMiB int64) ResourceSnapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	memAvail := readLinuxMemAvailableMiB()
	rss := readLinuxProcessRSSMiB()
	tmpBytes := dirSizeBytes(tmpDir)

	pressure := "OK"
	if memAvail >= 0 {
		if memAvail < safeModeMiB {
			pressure = "SAFE_MODE"
		} else if memAvail < pauseMiB {
			pressure = "PAUSE_PROBE"
		}
	}

	now := time.Now()
	return ResourceSnapshot{
		MemAvailableMiB: memAvail,
		GoHeapAllocMiB:  float64(ms.HeapAlloc) / (1024 * 1024),
		ProcessRSSMiB:   rss,
		TmpUsageBytes:   tmpBytes,
		Goroutines:      runtime.NumGoroutine(),
		ClockSynced:     now.Year() >= 2025,
		PressureLevel:   pressure,
		SampledAt:       now.UTC(),
	}
}

// readLinuxMemAvailableMiB reads /proc/meminfo on Linux; returns -1 on non-Linux hosts.
func readLinuxMemAvailableMiB() int64 {
	if runtime.GOOS != "linux" {
		return -1
	}
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return kb / 1024
				}
			}
		}
	}
	return -1
}

func readLinuxProcessRSSMiB() int64 {
	if runtime.GOOS != "linux" {
		return -1
	}
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return kb / 1024
				}
			}
		}
	}
	return -1
}

func dirSizeBytes(dir string) int64 {
	if dir == "" {
		return 0
	}
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// RingLog is a bounded, sanitized in-memory ring buffer for diagnostic events (§8, §9).
type LogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Module  string    `json:"module"`
	Message string    `json:"message"`
}

type RingLog struct {
	mu      sync.RWMutex
	max     int
	entries []LogEntry
}

func NewRingLog(maxEntries int) *RingLog {
	if maxEntries <= 0 {
		maxEntries = 200
	}
	return &RingLog{
		max:     maxEntries,
		entries: make([]LogEntry, 0, maxEntries),
	}
}

func (r *RingLog) Add(level, module, msg string) {
	// Defensive redaction: strip Bearer tokens or secret= fragments if accidentally passed.
	msg = sanitizeLogMessage(msg)
	if len(msg) > 512 {
		msg = msg[:512] + "..."
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) >= r.max {
		copy(r.entries, r.entries[1:])
		r.entries[len(r.entries)-1] = LogEntry{
			Time:    time.Now().UTC(),
			Level:   level,
			Module:  module,
			Message: msg,
		}
		return
	}
	r.entries = append(r.entries, LogEntry{
		Time:    time.Now().UTC(),
		Level:   level,
		Module:  module,
		Message: msg,
	})
}

func (r *RingLog) List() []LogEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]LogEntry, len(r.entries))
	copy(out, r.entries)
	return out
}

func sanitizeLogMessage(s string) string {
	lower := strings.ToLower(s)
	for _, needle := range []string{"bearer ", "secret=", "authorization:"} {
		if idx := strings.Index(lower, needle); idx >= 0 {
			return s[:idx+len(needle)] + "[REDACTED]"
		}
	}
	return s
}

// WriteHeartbeat writes a tiny timestamp file for the external procd watchdog (§7).
func WriteHeartbeat(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	content := strconv.FormatInt(time.Now().Unix(), 10) + "\n"
	if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
