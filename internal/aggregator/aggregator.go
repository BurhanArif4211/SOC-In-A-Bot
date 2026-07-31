package aggregator

import (
	"fmt"
	"sync"
	"time"

	"github.com/burhanarif4211/soc-in-a-bot/internal/watcher"
)

// AggregatedAlert is what the pipeline receives
type AggregatedAlert struct {
	SignatureID string
	Signature   string
	Count       int
	FirstAlert  watcher.Alert
	FirstTime   time.Time
	LastTime    time.Time
}

type alertGroup struct {
	count      int
	firstAlert watcher.Alert
	firstTime  time.Time
	lastTime   time.Time
	timer      *time.Timer
}

type Aggregator struct {
	window time.Duration
	mu     sync.Mutex
	groups map[string]*alertGroup // key = signature_id
	outCh  chan AggregatedAlert
	done   chan struct{}
}

func NewAggregator(windowSec int) *Aggregator {
	a := &Aggregator{
		window: time.Duration(windowSec) * time.Second,
		groups: make(map[string]*alertGroup),
		outCh:  make(chan AggregatedAlert, 100),
		done:   make(chan struct{}),
	}
	return a
}

// Output channel – pipeline reads from this
func (a *Aggregator) Output() <-chan AggregatedAlert {
	return a.outCh
}

// ProcessAlert ingests a raw alert; must be called from the same goroutine that consumes watcher.Alert
func (a *Aggregator) ProcessAlert(alert watcher.Alert) {
	sid := ""
	if alertObj, ok := alert.Raw["alert"].(map[string]interface{}); ok {
		if s, ok := alertObj["signature_id"].(float64); ok {
			sid = fmt.Sprintf("%.0f", s)
		}
	}
	if sid == "" {
		// cannot group, send immediately as a single alert
		a.outCh <- AggregatedAlert{
			SignatureID: sid,
			Signature:   alert.Signature,
			Count:       1,
			FirstAlert:  alert,
			FirstTime:   time.Now(),
			LastTime:    time.Now(),
		}
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	group, exists := a.groups[sid]
	now := time.Now()
	if !exists {
		// new group
		group = &alertGroup{
			count:      1,
			firstAlert: alert,
			firstTime:  now,
			lastTime:   now,
		}
		group.timer = time.AfterFunc(a.window, func() {
			a.flush(sid)
		})
		a.groups[sid] = group
	} else {
		// existing group: increment and reset timer
		group.count++
		group.lastTime = now
		group.timer.Stop()
		group.timer.Reset(a.window)
	}
}

// flush is called by the timer goroutine; it sends the aggregated alert and cleans up
func (a *Aggregator) flush(sid string) {
	a.mu.Lock()
	group, ok := a.groups[sid]
	if !ok {
		a.mu.Unlock()
		return
	}
	delete(a.groups, sid)
	a.mu.Unlock()

	a.outCh <- AggregatedAlert{
		SignatureID: sid,
		Signature:   group.firstAlert.Signature,
		Count:       group.count,
		FirstAlert:  group.firstAlert,
		FirstTime:   group.firstTime,
		LastTime:    group.lastTime,
	}
}

// Shutdown stops all pending timers and closes the output channel
func (a *Aggregator) Shutdown() {
	a.mu.Lock()
	for _, group := range a.groups {
		group.timer.Stop()
	}
	a.mu.Unlock()
	close(a.outCh)
}
