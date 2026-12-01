// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	marke "github.com/garrulus-it/erscheinungsbild"
)

// Erscheinungsbild: Vorgabe der Installation (Betreiber, einzelne Felder
// sperrbar) und je Mandant (Admins). Der Server rechnet die Farbwerte, misst
// die Kontraste und verweigert das Speichern, wenn eines der Ziele verfehlt
// wird. Ausgeliefert wird eine eigene Stildatei; freies CSS gibt es nicht.
// Die Vorgabe der Installation gilt für alle (auch die Anmeldeseite):
// Speichern, Einspielen, Zurückholen und Zurücksetzen dort nur mit frischem
// Code aus der Authenticator-App.

func (s *Server) brandRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.HandleFunc("GET /api/v1/marke", s.handleBrandInfo)
	mux.HandleFunc("GET /api/v1/marke.css", s.handleBrandCSS)
	mux.HandleFunc("GET /api/v1/marke/logo", s.handleBrandLogo)
	mux.HandleFunc("GET /api/v1/marke/datei/{art}", s.handleBrandFile)
	mux.Handle("GET /api/v1/erscheinungsbild/{ebene}", protected(s.handleBrandGet))
	mux.Handle("PUT /api/v1/erscheinungsbild/{ebene}", protected(s.handleBrandPut))
	mux.Handle("POST /api/v1/erscheinungsbild/{ebene}/vorschau", protected(s.handleBrandPreview))
	mux.Handle("POST /api/v1/erscheinungsbild/{ebene}/import", protected(s.handleBrandImport))
	mux.Handle("GET /api/v1/erscheinungsbild/{ebene}/export", protected(s.handleBrandExport))
	mux.Handle("POST /api/v1/erscheinungsbild/{ebene}/zurueckholen/{version}", protected(s.handleBrandRestore))
	mux.Handle("DELETE /api/v1/erscheinungsbild/{ebene}", protected(s.handleBrandReset))
}

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func storedToData(raw, logo, dark, dateien []byte) (marke.Daten, error) {
	return marke.Zusammensetzen(raw, logo, dark, dateien)
}

func dataToStored(d marke.Daten) (raw, logo, dark, dateien []byte, err error) { return d.Trennen() }

func brandChain(ctx context.Context, q queryer, tenant string) ([]marke.Ebene, error) {
	var arg any
	if tenant != "" {
		arg = tenant
	}
	rows, err := q.Query(ctx, `SELECT origin, data, logo, logo_dark, dateien FROM openexclusa.brand_chain($1)`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []marke.Ebene
	for rows.Next() {
		var origin string
		var raw, logo, dark, files []byte
		if err := rows.Scan(&origin, &raw, &logo, &dark, &files); err != nil {
			return nil, err
		}
		d, err := storedToData(raw, logo, dark, files)
		if err != nil {
			return nil, err
		}
		out = append(out, marke.Ebene{Herkunft: origin, Daten: d})
	}
	return out, rows.Err()
}

// brandFor: wirksames Erscheinungsbild für einen Mandanten (oder die
// Installation, tenant leer), gelesen über die Dienst-Rolle.
// Die Seiten ohne Anmeldung fragen es oft ab; geladen und zusammengeführt
// wird nur, wenn sich der Stempel der Kette (brand_stamp) geändert hat.
func (s *Server) brandFor(ctx context.Context, tenant string) (marke.Wirksam, error) {
	var stamp string
	if err := s.svc.QueryRow(ctx, `SELECT openexclusa.brand_stamp($1)`, scopeArg(tenant)).Scan(&stamp); err != nil {
		return marke.Wirksam{}, err
	}
	s.brandMu.Lock()
	e, ok := s.brandCache[tenant]
	s.brandMu.Unlock()
	if ok && e.stamp == stamp {
		return e.wk, nil
	}
	chain, err := brandChain(ctx, s.svc, tenant)
	if err != nil {
		return marke.Wirksam{}, err
	}
	wk := marke.Zusammenfuehren(chain)
	s.brandMu.Lock()
	if s.brandCache == nil || len(s.brandCache) >= 512 {
		s.brandCache = map[string]brandEntry{}
	}
	s.brandCache[tenant] = brandEntry{stamp: stamp, wk: wk}
	s.brandMu.Unlock()
	return wk, nil
}

type brandEntry struct {
	stamp string
	wk    marke.Wirksam
}

// brandTenant: Mandant aus ?mandant=, nur wenn die angemeldete Person ihn
// sieht; sonst die Installation.
func (s *Server) brandTenant(r *http.Request) string {
	m := r.URL.Query().Get("mandant")
	if m == "" || !uuidPattern.MatchString(m) {
		return ""
	}
	user := s.optionalUser(r)
	if user == "" {
		return ""
	}
	ok := false
	s.withUser(r.Context(), user, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT $1::uuid IN (SELECT openexclusa.visible_tenants())`, m).Scan(&ok)
	})
	if !ok {
		return ""
	}
	return m
}

func (s *Server) handleBrandInfo(w http.ResponseWriter, r *http.Request) {
	tenant := s.brandTenant(r)
	wk, err := s.brandFor(r.Context(), tenant)
	if err != nil {
		internalError(w, "marke", err)
		return
	}
	logo := map[string]any{"hell": wk.Logo != nil, "dunkel": wk.LogoDunkel != nil}
	if wk.Logo != nil {
		logo["sha256"] = wk.Logo.SHA256
	}
	w.Header().Set("Cache-Control", "no-store")
	files := map[string]string{}
	for name, b := range map[string]*marke.Bild{"favicon": wk.Favicon, "anmeldebild": wk.Anmeldebild} {
		if b != nil {
			files[name] = b.SHA256
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": wk.Name, "siegel": wk.Siegel, "hinweis_anmeldung": wk.HinweisAnmeldung,
		"schrift": wk.Schrift, "leiste": wk.Leiste, "logo": logo, "mandant": tenant, "fusszeile": wk.Fusszeile, "dateien": files})
}

func (s *Server) handleBrandCSS(w http.ResponseWriter, r *http.Request) {
	tenant := s.brandTenant(r)
	wk, err := s.brandFor(r.Context(), tenant)
	if err != nil {
		internalError(w, "marke", err)
		return
	}
	tok, err := wk.Tokens()
	if err != nil || !tok.OK() {
		// Gespeichert wird nur, was die Prüfung besteht; ändern sich die
		// Regeln, gilt bis zur nächsten Speicherung die Familie.
		tok, _ = marke.Ableiten("", "nacht", "")
		wk.Werte = marke.Werte{}
	}
	css := marke.CSS(wk, tok, func(art, sha string) string {
		q := url.Values{"v": {sha[:16]}}
		if tenant != "" {
			q.Set("mandant", tenant)
		}
		return s.base + "/api/v1/marke/datei/" + art + "?" + q.Encode()
	})
	sum := sha256.Sum256([]byte(css))
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	io.WriteString(w, css)
}

func (s *Server) handleBrandLogo(w http.ResponseWriter, r *http.Request) {
	tenant := s.brandTenant(r)
	wk, err := s.brandFor(r.Context(), tenant)
	if err != nil {
		internalError(w, "marke", err)
		return
	}
	b := wk.Logo
	if r.URL.Query().Get("dunkel") == "1" && wk.LogoDunkel != nil {
		b = wk.LogoDunkel
	}
	if b == nil {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	etag := `"` + b.SHA256[:16] + `"`
	w.Header().Set("Content-Type", b.Typ)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.Header().Set("Content-Disposition", "inline; filename=logo")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(b.Daten)
}

// handleBrandFile liefert Schrift, Favicon oder Bild der Anmeldeseite.
func (s *Server) handleBrandFile(w http.ResponseWriter, r *http.Request) {
	tenant := s.brandTenant(r)
	wk, err := s.brandFor(r.Context(), tenant)
	if err != nil {
		internalError(w, "marke", err)
		return
	}
	b := map[string]*marke.Bild{"schriftdatei": wk.Schriftdatei, "schriftdatei_fett": wk.SchriftdateiFett, "favicon": wk.Favicon,
		"anmeldebild": wk.Anmeldebild}[r.PathValue("art")]
	if b == nil {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	etag := `"` + b.SHA256[:16] + `"`
	w.Header().Set("Content-Type", b.Typ)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(b.Daten)
}

// --- Bearbeiten -------------------------------------------------------------

func brandScope(r *http.Request) (tenant string, installation bool, ok bool) {
	e := r.PathValue("ebene")
	if e == "installation" {
		return "", true, true
	}
	return e, false, uuidPattern.MatchString(e)
}

func scopeArg(tenant string) any {
	if tenant == "" {
		return nil
	}
	return tenant
}

func (s *Server) requireBrandEdit(ctx context.Context, tx pgx.Tx, tenant string) error {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT openexclusa.brand_may_edit($1)`, scopeArg(tenant)).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errNotFound
	}
	return nil
}

// brandOwn: eigene, aktuelle Daten der Ebene (leer, wenn es keine gibt).
func brandOwn(ctx context.Context, tx pgx.Tx, tenant string, version *int) (marke.Daten, int, error) {
	var v int
	var raw, logo, dark, files []byte
	var arg any
	if version != nil {
		arg = *version
	}
	err := tx.QueryRow(ctx, `SELECT version, data, logo, logo_dark, dateien FROM openexclusa.brand_version($1, $2)`, scopeArg(tenant), arg).
		Scan(&v, &raw, &logo, &dark, &files)
	if errors.Is(err, pgx.ErrNoRows) {
		return marke.Daten{Schema: marke.Schema}, 0, nil
	}
	if err != nil {
		return marke.Daten{}, 0, err
	}
	d, err := storedToData(raw, logo, dark, files)
	return d, v, err
}

// brandView: was die Einstellungsseite braucht.
func (s *Server) brandView(ctx context.Context, tx pgx.Tx, tenant string, own marke.Daten, version int) (map[string]any, error) {
	chain, err := brandChain(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	var parent []marke.Ebene
	if tenant != "" {
		for _, e := range chain {
			if e.Herkunft != tenant {
				parent = append(parent, e)
			}
		}
	}
	merged := marke.Zusammenfuehren(append(parent, marke.Ebene{Herkunft: ebeneName(tenant), Daten: own}))
	inherited := marke.Zusammenfuehren(parent)
	tok, err := merged.Tokens()
	if err != nil {
		return nil, err
	}
	var locked []string
	if tenant != "" && len(chain) > 0 && chain[0].Herkunft == "installation" {
		locked = chain[0].Daten.Gesperrt
	}
	hist := []map[string]any{}
	rows, err := tx.Query(ctx, `SELECT version, action, restored_from, by_name, created_at FROM openexclusa.brand_history($1)`, scopeArg(tenant))
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v int
		var action, by string
		var from *int
		var at time.Time
		if err := rows.Scan(&v, &action, &from, &by, &at); err != nil {
			rows.Close()
			return nil, err
		}
		hist = append(hist, map[string]any{"version": v, "aktion": action, "von_version": from, "von": by, "am": at})
	}
	rows.Close()
	ownView := own
	logo := map[string]any{"hell": own.Logo != nil, "dunkel": own.LogoDunkel != nil}
	if own.Logo != nil {
		logo["hell_sha256"] = own.Logo.SHA256
	}
	if own.LogoDunkel != nil {
		logo["dunkel_sha256"] = own.LogoDunkel.SHA256
	}
	files := map[string]string{}
	for name, bp := range ownView.Dateien() {
		if *bp != nil {
			files[name] = (*bp).SHA256
		}
		*bp = nil
	}
	return map[string]any{"eigene": ownView, "logo": logo, "dateien": files, "version": version, "wirksam": merged, "geerbt": inherited,
		"tokens": tok, "gesperrt": locked, "versionen": hist, "felder": marke.Felder, "ableitung": marke.Ableitung,
		"werte_liste": marke.WertDefs(), "familie": marke.FamilieWerte()}, nil
}

func ebeneName(tenant string) string {
	if tenant == "" {
		return "installation"
	}
	return tenant
}

func (s *Server) handleBrandGet(w http.ResponseWriter, r *http.Request) {
	tenant, _, ok := brandScope(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "erscheinungsbild", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := s.requireBrandEdit(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		own, v, err := brandOwn(ctx, tx, tenant, nil)
		if err != nil {
			return 0, nil, err
		}
		out, err := s.brandView(ctx, tx, tenant, own, v)
		return http.StatusOK, out, err
	})
}

// brandInput: Daten aus der Einstellungsseite. Logos kommen als Base64 mit
// Typ; „behalten“ übernimmt das gespeicherte Logo.
type brandInput struct {
	marke.Daten
	LogoBehalten       bool `json:"logo_behalten"`
	LogoDunkelBehalten bool `json:"logo_dunkel_behalten"`
	// Behalten: weitere gespeicherte Dateien übernehmen (schriftdatei,
	// schriftdatei_fett, favicon, anmeldebild).
	Behalten []string `json:"behalten"`
	// Code: frischer Code aus der App (nur Ebene Installation).
	Code string `json:"code"`
}

// brandConfirm verlangt für die Ebene Installation einen frischen Code
// (nach der Prüfung der Berechtigung, damit Unbefugte nur „nicht gefunden“
// sehen).
func (s *Server) brandConfirm(r *http.Request, tenant, code string) error {
	if tenant != "" {
		return nil
	}
	return s.confirmCode(r, code)
}

// brandCode liest den Code aus einem Aufruf ohne weitere Daten
// (Zurückholen, Zurücksetzen); ohne Inhalt ist er leer.
func brandCode(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.ContentLength == 0 {
		return "", true
	}
	var in struct {
		Code string `json:"code"`
	}
	if !readJSONMax(w, r, &in, 4096) {
		return "", false
	}
	return in.Code, true
}

// prepareBrand prüft Eingaben, Sperren und Kontraste. Gibt die geprüften
// Daten und die Tokens zurück.
func (s *Server) prepareBrand(ctx context.Context, tx pgx.Tx, tenant string, in brandInput) (marke.Daten, marke.Tokens, error) {
	d := in.Daten
	if in.LogoBehalten {
		in.Behalten = append(in.Behalten, "logo")
	}
	if in.LogoDunkelBehalten {
		in.Behalten = append(in.Behalten, "logo_dunkel")
	}
	if len(in.Behalten) > 0 {
		own, _, err := brandOwn(ctx, tx, tenant, nil)
		if err != nil {
			return d, marke.Tokens{}, err
		}
		ownFiles, newFiles := own.Dateien(), d.Dateien()
		for _, name := range in.Behalten {
			if src, ok := ownFiles[name]; ok {
				*newFiles[name] = *src
			}
		}
	}
	if err := d.Pruefen(tenant == ""); err != nil {
		return d, marke.Tokens{}, badRequest(err.Error())
	}
	chain, err := brandChain(ctx, tx, tenant)
	if err != nil {
		return d, marke.Tokens{}, err
	}
	var parent []marke.Ebene
	if tenant != "" {
		for _, e := range chain {
			if e.Herkunft != tenant {
				parent = append(parent, e)
			}
		}
		if len(chain) > 0 && chain[0].Herkunft == "installation" {
			if f := marke.VerletztSperre(d, chain[0].Daten.Gesperrt); f != "" {
				return d, marke.Tokens{}, &apiError{http.StatusConflict, "Dieses Feld legt die Installation fest: " + f}
			}
		}
	}
	merged := marke.Zusammenfuehren(append(parent, marke.Ebene{Herkunft: ebeneName(tenant), Daten: d}))
	tok, err := merged.Tokens()
	if err != nil {
		return d, tok, badRequest(err.Error())
	}
	return d, tok, nil
}

func (s *Server) saveBrand(w http.ResponseWriter, r *http.Request, in brandInput, action string) {
	tenant, _, ok := brandScope(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "erscheinungsbild", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := s.requireBrandEdit(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		d, tok, err := s.prepareBrand(ctx, tx, tenant, in)
		if err != nil {
			return 0, nil, err
		}
		if !tok.OK() {
			return http.StatusUnprocessableEntity, map[string]any{"fehler": "Kontrast nicht erreicht: " + tok.Fehlend(), "tokens": tok}, nil
		}
		if err := s.brandConfirm(r, tenant, in.Code); err != nil {
			return 0, nil, err
		}
		raw, logo, dark, files, err := dataToStored(d)
		if err != nil {
			return 0, nil, err
		}
		var v int
		if err := tx.QueryRow(ctx, `SELECT openexclusa.brand_save($1, $2, $3, $4, $5, $6, $7, NULL)`, scopeArg(tenant), raw, logo, dark, files,
			marke.Ableitung, action).Scan(&v); err != nil {
			return 0, nil, err
		}
		out, err := s.brandView(ctx, tx, tenant, d, v)
		return http.StatusOK, out, err
	})
}

func (s *Server) handleBrandPut(w http.ResponseWriter, r *http.Request) {
	var in brandInput
	if !readJSONMax(w, r, &in, marke.MaxDatei) {
		return
	}
	s.saveBrand(w, r, in, "gespeichert")
}

func (s *Server) handleBrandImport(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, marke.MaxDatei))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "Datei zu groß.")
		return
	}
	_, installation, _ := brandScope(r)
	// Mit Code kommt die Datei verpackt: {"datei": {...}, "code": "…"}.
	var huelle struct {
		Datei json.RawMessage `json:"datei"`
		Code  string          `json:"code"`
	}
	if json.Unmarshal(body, &huelle) == nil && len(huelle.Datei) > 0 {
		body = huelle.Datei
	}
	d, err := marke.LeseDatei(body, installation)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.saveBrand(w, r, brandInput{Daten: d, Code: huelle.Code}, "eingespielt")
}

func (s *Server) handleBrandPreview(w http.ResponseWriter, r *http.Request) {
	tenant, _, ok := brandScope(r)
	var in brandInput
	if !readJSONMax(w, r, &in, marke.MaxDatei) {
		return
	}
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "erscheinungsbild", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := s.requireBrandEdit(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		_, tok, err := s.prepareBrand(ctx, tx, tenant, in)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"tokens": tok, "ok": tok.OK()}, nil
	})
}

func (s *Server) handleBrandExport(w http.ResponseWriter, r *http.Request) {
	tenant, _, ok := brandScope(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	var file []byte
	err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		if err := s.requireBrandEdit(r.Context(), tx, tenant); err != nil {
			return err
		}
		d, _, err := brandOwn(r.Context(), tx, tenant, nil)
		if err != nil {
			return err
		}
		file, err = d.Datei()
		return err
	})
	if err != nil {
		writeDBError(w, "erscheinungsbild", err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="erscheinungsbild.json"`)
	w.Write(file)
}

func (s *Server) handleBrandRestore(w http.ResponseWriter, r *http.Request) {
	tenant, _, ok := brandScope(r)
	v, err := strconv.Atoi(r.PathValue("version"))
	if !ok || err != nil || v < 1 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	code, ok := brandCode(w, r)
	if !ok {
		return
	}
	s.handle(w, r, "erscheinungsbild", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := s.requireBrandEdit(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		old, got, err := brandOwn(ctx, tx, tenant, &v)
		if err != nil {
			return 0, nil, err
		}
		if got != v {
			return 0, nil, errNotFound
		}
		d, tok, err := s.prepareBrand(ctx, tx, tenant, brandInput{Daten: old})
		if err != nil {
			return 0, nil, err
		}
		if !tok.OK() {
			return 0, nil, &apiError{http.StatusUnprocessableEntity, "Kontrast nicht erreicht: " + tok.Fehlend()}
		}
		if err := s.brandConfirm(r, tenant, code); err != nil {
			return 0, nil, err
		}
		raw, logo, dark, files, err := dataToStored(d)
		if err != nil {
			return 0, nil, err
		}
		var nv int
		if err := tx.QueryRow(ctx, `SELECT openexclusa.brand_save($1, $2, $3, $4, $5, $6, 'zurueckgeholt', $7)`, scopeArg(tenant), raw, logo, dark, files,
			marke.Ableitung, v).Scan(&nv); err != nil {
			return 0, nil, err
		}
		out, err := s.brandView(ctx, tx, tenant, d, nv)
		return http.StatusOK, out, err
	})
}

// handleBrandReset: zurück zur Vorgabe (Familie bzw. übergeordnete Ebene),
// als neue, leere Version.
func (s *Server) handleBrandReset(w http.ResponseWriter, r *http.Request) {
	tenant, _, ok := brandScope(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	code, ok := brandCode(w, r)
	if !ok {
		return
	}
	s.handle(w, r, "erscheinungsbild", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := s.requireBrandEdit(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		if err := s.brandConfirm(r, tenant, code); err != nil {
			return 0, nil, err
		}
		empty := marke.Daten{Schema: marke.Schema}
		raw, _, _, _, _ := dataToStored(empty)
		var v int
		if err := tx.QueryRow(ctx, `SELECT openexclusa.brand_save($1, $2, NULL, NULL, '{}', $3, 'zurueckgesetzt', NULL)`, scopeArg(tenant), raw,
			marke.Ableitung).Scan(&v); err != nil {
			return 0, nil, err
		}
		out, err := s.brandView(ctx, tx, tenant, empty, v)
		return http.StatusOK, out, err
	})
}

// brandMailName: Name in Mails (Mail-Name, sonst Name, sonst Produkt).
func (s *Server) brandMailName(ctx context.Context, tenant string) (name, button string) {
	wk, err := s.brandFor(ctx, tenant)
	if err != nil {
		return "OpenExclusa", ""
	}
	name = strings.TrimSpace(wk.MailName)
	if name == "" {
		name = wk.Name
	}
	if name == "" {
		name = "OpenExclusa"
	}
	button = wk.MailKnopffarbe
	if button == "" {
		if tok, err := marke.Ableiten(wk.Markenfarbe, wk.Leiste, ""); err == nil {
			button = tok.Hell["marke"]
		}
	}
	return name, button
}
