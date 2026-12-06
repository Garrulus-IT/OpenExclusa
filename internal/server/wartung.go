// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"log/slog"
	"time"
)

// Maintain führt die Hintergrundläufe aus: eine Minute nach dem Start, danach
// stündlich: Abgleich der Anmeldekonten mit den Verzeichnissen. Daneben läuft
// der schnelle Takt (Postausgang, fällige Vorgänge) alle 30 Sekunden und
// sofort, wenn eine Mail eingereiht wurde.
func (s *Server) Maintain(ctx context.Context) {
	go s.maintainFast(ctx)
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
		{"postausgang aufräumen", func(ctx context.Context) error {
			_, err := s.svc.Exec(ctx, `SELECT openexclusa.mail_cleanup()`)
			return err
		}},
		{"bestätigungen aufräumen", func(ctx context.Context) error {
			_, err := s.svc.Exec(ctx, `SELECT openexclusa.ad_bestaetigungen_aufraeumen()`)
			return err
		}},
		{"löschfrist protokolle", s.ExpireProtocols},
		{"fristen mitteilungen", s.RunNoticeDeadlines},
		{"löschfrist mitteilungen", s.ExpireNotices},
	}
}

func (s *Server) maintainFast(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.mailWake:
		}
		for _, job := range s.fastJobs() {
			if err := job.run(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("wartung", "lauf", job.name, "fehler", err)
			}
		}
	}
}

func (s *Server) fastJobs() []maintenanceJob {
	return []maintenanceJob{
		{"postausgang", s.SendMails},
		{"vorgaenge", s.RunOperations},
		{"protokolle", s.DeliverProtocols},
	}
}
