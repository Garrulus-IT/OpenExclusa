// SPDX-License-Identifier: AGPL-3.0-only

package server

import "time"

// rateWindow: höchstens n Anfragen je Schlüssel und Minute.
type rateWindow struct {
	n     int
	mu    chan struct{}
	start map[string]time.Time
	count map[string]int
}

func newRateWindow(n int) *rateWindow {
	return &rateWindow{n: n, mu: make(chan struct{}, 1), start: map[string]time.Time{}, count: map[string]int{}}
}

func (l *rateWindow) allow(key string, now time.Time) bool {
	l.mu <- struct{}{}
	defer func() { <-l.mu }()
	if len(l.start) > 10000 {
		for k, t := range l.start {
			if now.Sub(t) >= time.Minute {
				delete(l.start, k)
				delete(l.count, k)
			}
		}
	}
	if t, ok := l.start[key]; !ok || now.Sub(t) >= time.Minute {
		l.start[key], l.count[key] = now, 0
	}
	l.count[key]++
	return l.count[key] <= l.n
}
