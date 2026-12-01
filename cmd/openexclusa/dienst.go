// SPDX-License-Identifier: AGPL-3.0-only

package main

// Betrieb mit HTTPS durch OpenExclusa selbst: Port 443 kommt von systemd
// (openexclusa.socket), Adresse und Zertifikat aus der Einrichtung im
// Browser. Solange die Einrichtung offen ist, läuft nur sie.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/server"
	"github.com/garrulus-it/openexclusa/internal/version"
)

// errRestart: Der Server beendet sich für einen Neustart durch systemd
// (neue Adresse). Restart=on-failure startet ihn wieder.
var errRestart = errors.New("Neustart für die neue Adresse")

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(fehlerLog{}, "", 0),
	}
}

// fehlerLog leitet Meldungen von net/http ins Log, ohne die vielen
// abgebrochenen TLS-Handshakes: Browser brechen ab, solange sie dem
// Zertifikat (noch) nicht vertrauen.
type fehlerLog struct{}

func (fehlerLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("TLS handshake error")) {
		return len(p), nil
	}
	slog.Warn("HTTP-Server", "meldung", string(bytes.TrimSpace(p)))
	return len(p), nil
}

// serveOwnHTTPS: Einrichtung (falls offen), danach der Server mit dem
// Zertifikat aus der Datenbank.
func serveOwnHTTPS(ctx context.Context, addr string, pool, svc *pgxpool.Pool, key []byte) error {
	ln, fromSystemd, err := listenSystemdTCP()
	if err != nil {
		return err
	}
	if !fromSystemd {
		if addr == "" {
			return errors.New("kein Port: Mit HTTPS durch OpenExclusa kommt Port 443 von openexclusa.socket " +
				"(systemctl enable --now openexclusa.socket); ohne systemd -adresse angeben, z. B. -adresse :8443")
		}
		if ln, err = net.Listen("tcp", addr); err != nil {
			return err
		}
	}
	q := newConnQueue(ln)
	open, err := server.SetupOpen(ctx, svc)
	if err != nil {
		return err
	}
	if open {
		if err := runSetup(ctx, svc, key, q); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	in, err := server.ReadInstall(ctx, svc)
	if err != nil {
		return err
	}
	if in.BaseURL == nil || len(in.Names) == 0 {
		return errors.New("keine Adresse gespeichert: Die Einrichtung lief auf der Shell (openexclusa einrichten). " +
			"Entweder hinter einem Reverse Proxy mit OPENEXCLUSA_BASIS_URL betreiben (docs/betrieb.md) oder neu installieren")
	}
	bu, err := url.Parse(*in.BaseURL)
	if err != nil {
		return err
	}
	h, err := server.LoadHTTPS(ctx, svc, key)
	if err != nil {
		return err
	}
	restartCh := make(chan struct{})
	var restartOnce sync.Once
	srv, err := server.New(server.Config{BaseURL: bu, Origins: server.OriginsFor(in.Names), HTTPS: h, Container: imContainer,
		Restart: func() { restartOnce.Do(func() { close(restartCh) }) }}, pool, svc, key)
	if err != nil {
		return err
	}
	hs := newHTTPServer(srv.Handler())
	hs.TLSConfig = h.TLSConfig()
	errc := make(chan error, 1)
	go srv.Maintain(ctx)
	go h.RunRenewal(ctx)
	go func() { errc <- hs.ServeTLS(q.listener(), "", "") }()
	slog.Info("OpenExclusa läuft", "adresse", ln.Addr().String(), "basis", bu.String(), "tls", "eigenes HTTPS",
		"systemd", fromSystemd, "fingerabdruck", h.Fingerprint(), "version", version.Version)
	restarting := false
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	case <-restartCh:
		restarting = true
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil {
		return err
	}
	if restarting {
		return errRestart
	}
	return nil
}

// runSetup liefert die Einrichtung aus, bis sie abgeschlossen ist.
func runSetup(ctx context.Context, svc *pgxpool.Pool, key []byte, q *connQueue) error {
	if err := server.EnsureSetupCert(ctx, svc, key, server.HostNames()); err != nil {
		return fmt.Errorf("vorläufiges Zertifikat: %w", err)
	}
	h, err := server.LoadHTTPS(ctx, svc, key)
	if err != nil {
		return err
	}
	setup, err := server.NewSetup(svc, key, nil)
	if err != nil {
		return err
	}
	hs := newHTTPServer(setup.Handler())
	hs.TLSConfig = h.TLSConfig()
	errc := make(chan error, 1)
	go func() { errc <- hs.ServeTLS(q.listener(), "", "") }()
	woher := "Link aus `openexclusa installieren` bzw. `einrichtungslink`"
	if imContainer {
		woher = "Link steht oben im Log; neuer Link: docker compose restart openexclusa"
	}
	slog.Info("Einrichtung offen: nur sie ist erreichbar ("+woher+")",
		"adresse", q.ln.Addr().String(), "fingerabdruck", h.Fingerprint())
	select {
	case <-setup.Done():
	case <-ctx.Done():
	case err := <-errc:
		return err
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}

// connQueue: Die Einrichtung und danach der Server benutzen denselben
// Socket. Eine Schleife nimmt Verbindungen an und verteilt sie an den
// jeweils aktiven Server; dessen Close beendet nur sein Accept, nicht den
// Socket.
type connQueue struct {
	ln   net.Listener
	ch   chan net.Conn
	errc chan error
}

func newConnQueue(ln net.Listener) *connQueue {
	q := &connQueue{ln: ln, ch: make(chan net.Conn), errc: make(chan error, 1)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				q.errc <- err
				return
			}
			q.ch <- c
		}
	}()
	return q
}

// listener liefert einen Listener für einen Server; Close beendet nur ihn.
func (q *connQueue) listener() net.Listener {
	return &queueListener{q: q, done: make(chan struct{})}
}

type queueListener struct {
	q    *connQueue
	done chan struct{}
	once sync.Once
}

func (l *queueListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.q.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	case err := <-l.q.errc:
		l.q.errc <- err
		return nil, err
	}
}

func (l *queueListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *queueListener) Addr() net.Addr { return l.q.ln.Addr() }

// listenSystemdTCP übernimmt den Socket von openexclusa.socket.
func listenSystemdTCP() (net.Listener, bool, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, false, nil
	}
	if n := os.Getenv("LISTEN_FDS"); n != "1" {
		return nil, false, fmt.Errorf("systemd übergibt %q Sockets, erwartet genau einen (openexclusa.socket)", n)
	}
	os.Unsetenv("LISTEN_PID")
	os.Unsetenv("LISTEN_FDS")
	os.Unsetenv("LISTEN_FDNAMES")
	f := os.NewFile(3, "openexclusa.socket")
	defer f.Close()
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, false, fmt.Errorf("Socket von systemd: %w", err)
	}
	return ln, true, nil
}

// refuseSocket schließt jede Verbindung auf dem Socket von systemd, solange
// OpenExclusa hinter einem Reverse Proxy läuft: Wer die alte Adresse
// aufruft, bekommt sofort einen Fehler statt einer hängenden Verbindung.
func refuseSocket(ln net.Listener) {
	slog.Info("hinter einem Proxy: Port von openexclusa.socket wird nicht bedient, Verbindungen werden geschlossen (abschalten: systemctl disable --now openexclusa.socket)", "port", ln.Addr().String())
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Close()
	}
}
