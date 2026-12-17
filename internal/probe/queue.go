package probe

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/hdwy001/autoroute-openclash/internal/cache"
)

type Task struct {
	Key         cache.Key
	ETLDPlusOne string
	Priority    int // higher = higher priority (e.g. explicit connection failure > passive DNS query)
}

type QueueStats struct {
	QueueLen          int   `json:"queue_len"`
	InFlight          int   `json:"in_flight"`
	EnqueuedTotal     int64 `json:"enqueued_total"`
	MergedTotal       int64 `json:"merged_total"`
	DroppedFullTotal  int64 `json:"dropped_full_total"`
	DroppedETLDTotal  int64 `json:"dropped_etld_total"`
	CompletedTotal    int64 `json:"completed_total"`
	Paused            bool  `json:"paused"`
}

// WorkerPool implements bounded queue (default 128), concurrency 2 (max 3),
// per-key singleflight deduplication, and per-eTLD+1 pending caps (§6, §8).
type WorkerPool struct {
	mu               sync.Mutex
	maxQueue         int
	concurrency      int
	maxPendingETLD   int
	ch               chan Task
	inFlight         map[string]struct{}
	pendingByETLD    map[string]int
	paused           atomic.Bool

	enqueuedTotal    atomic.Int64
	mergedTotal      atomic.Int64
	droppedFullTotal atomic.Int64
	droppedETLDTotal atomic.Int64
	completedTotal   atomic.Int64

	handler func(ctx context.Context, task Task)
	wg      sync.WaitGroup
}

func NewWorkerPool(maxQueue, concurrency, maxPendingETLD int, handler func(ctx context.Context, task Task)) *WorkerPool {
	if maxQueue <= 0 {
		maxQueue = 128
	}
	if concurrency <= 0 {
		concurrency = 2
	}
	if concurrency > 3 {
		concurrency = 3
	}
	if maxPendingETLD <= 0 {
		maxPendingETLD = 4
	}
	return &WorkerPool{
		maxQueue:       maxQueue,
		concurrency:    concurrency,
		maxPendingETLD: maxPendingETLD,
		ch:             make(chan Task, maxQueue),
		inFlight:       make(map[string]struct{}, maxQueue),
		pendingByETLD:  make(map[string]int),
		handler:        handler,
	}
}

func (wp *WorkerPool) Start(ctx context.Context) {
	for i := 0; i < wp.concurrency; i++ {
		wp.wg.Add(1)
		go func() {
			defer wp.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case task, ok := <-wp.ch:
					if !ok {
						return
					}
					if wp.handler != nil {
						wp.handler(ctx, task)
					}
					wp.markDone(task)
					wp.completedTotal.Add(1)
				}
			}
		}()
	}
}

func (wp *WorkerPool) Wait() {
	wp.wg.Wait()
}

func (wp *WorkerPool) SetPaused(paused bool) {
	wp.paused.Store(paused)
}

// Enqueue is strictly non-blocking: merges duplicate in-flight keys (singleflight),
// enforces per-eTLD+1 fairness, and drops cleanly when full (§6).
func (wp *WorkerPool) Enqueue(task Task) (accepted bool, reason string) {
	if wp.paused.Load() {
		wp.droppedFullTotal.Add(1)
		return false, "paused_memory_pressure"
	}

	kStr := task.Key.String()
	wp.mu.Lock()
	if _, exists := wp.inFlight[kStr]; exists {
		wp.mu.Unlock()
		wp.mergedTotal.Add(1)
		return false, "singleflight_merged"
	}
	if task.ETLDPlusOne != "" && wp.pendingByETLD[task.ETLDPlusOne] >= wp.maxPendingETLD {
		wp.mu.Unlock()
		wp.droppedETLDTotal.Add(1)
		return false, "etld_quota_exceeded"
	}
	wp.inFlight[kStr] = struct{}{}
	if task.ETLDPlusOne != "" {
		wp.pendingByETLD[task.ETLDPlusOne]++
	}
	wp.mu.Unlock()

	select {
	case wp.ch <- task:
		wp.enqueuedTotal.Add(1)
		return true, "enqueued"
	default:
		wp.markDone(task)
		wp.droppedFullTotal.Add(1)
		return false, "queue_full"
	}
}

func (wp *WorkerPool) markDone(task Task) {
	kStr := task.Key.String()
	wp.mu.Lock()
	delete(wp.inFlight, kStr)
	if task.ETLDPlusOne != "" {
		if wp.pendingByETLD[task.ETLDPlusOne] <= 1 {
			delete(wp.pendingByETLD, task.ETLDPlusOne)
		} else {
			wp.pendingByETLD[task.ETLDPlusOne]--
		}
	}
	wp.mu.Unlock()
}

func (wp *WorkerPool) Stats() QueueStats {
	wp.mu.Lock()
	inF := len(wp.inFlight)
	wp.mu.Unlock()
	return QueueStats{
		QueueLen:         len(wp.ch),
		InFlight:         inF,
		EnqueuedTotal:    wp.enqueuedTotal.Load(),
		MergedTotal:      wp.mergedTotal.Load(),
		DroppedFullTotal: wp.droppedFullTotal.Load(),
		DroppedETLDTotal: wp.droppedETLDTotal.Load(),
		CompletedTotal:   wp.completedTotal.Load(),
		Paused:           wp.paused.Load(),
	}
}
