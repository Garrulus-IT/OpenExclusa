// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"log/slog"
	"time"
)

// Maintain führt die Hintergrundläufe aus: eine Minute nach dem Start, danach
// stündlich: Abgleich der Anmeldekonten mit den Verzeichnissen.
func (s *Server) Maintain(ctx context.Context) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, job := range s.maintenanceJobs() {
			if err := job.run(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("wartung", "lauf", job.name, "fehler", err)
			}
		}
		t.Reset(time.Hour)
	}
}

type maintenanceJob struct {
	name string
	run  func(context.Context) error
}

func (s *Server) maintenanceJobs() []maintenanceJob {
	return []maintenanceJob{
		{"verzeichnisse", func(ctx context.Context) error { s.SyncDirectories(ctx); return nil }},
	}
}
