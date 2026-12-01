// SPDX-License-Identifier: AGPL-3.0-only

package protokoll

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// DMSApp ist die Anbindung an ein DMS über die DMS-App-API (
// DMS, on-premises über das DMS http gateway).
//
// Ablage ohne Benutzer (laut Doku der DMS-App, „Speichern eines neuen
// DMS-Objekts ohne Benutzerinteraktion“):
//  1. POST /dms/r/{repo}/blob/chunk/ mit der Datei → Location des Uploads
//  2. POST /dms/r/{repo}/o2m mit filename, sourceCategory, sourceId,
//     contentLocationUri und sourceProperties → Location mit der Dokument-ID
//
// Die Zuordnung der Eigenschaften (sourceId → DMS-Kategorie und -Felder)
// richten die DMS-Admins in der DMS-App ein („externe Quelle“). Anmeldung
// mit dem API-Schlüssel eines technischen Benutzers als Bearer.
type DMSApp struct {
	Ziel
	Repo      string
	Quelle    string            // sourceId, z. B. /openexclusa/protokolle
	Kategorie string            // sourceCategory
	Felder    map[string]string // unser Feld → Schlüssel der Eigenschaft in der Quelle
}

// Felder, die sich zuordnen lassen.
var DMSFelder = []string{"nummer", "vorgang", "stichtag", "name", "vorname", "nachname", "anmeldename", "personalnummer", "einheit", "ticket", "konto_id", "mail"}

var repoMuster = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

func (d DMSApp) pruefeEinstellungen() error {
	if !repoMuster.MatchString(d.Repo) {
		return errors.New("Repository-ID fehlt oder ist ungültig.")
	}
	if strings.TrimSpace(d.Schluessel) == "" {
		return errors.New("Kein API-Schlüssel hinterlegt.")
	}
	if d.Quelle == "" || d.Kategorie == "" {
		return errors.New("Quelle und Kategorie bitte eintragen.")
	}
	return nil
}

func (d DMSApp) kopf() map[string]string {
	// Die DMS-App verlangt bei schreibenden Anfragen einen Origin (CSRF-Schutz).
	return map[string]string{"Origin": d.basis(), "Accept": "application/hal+json"}
}

// Pruefen: Repository erreichbar und Schlüssel gültig.
func (d DMSApp) Pruefen(ctx context.Context) error {
	if !repoMuster.MatchString(d.Repo) {
		return errors.New("Repository-ID fehlt oder ist ungültig.")
	}
	if strings.TrimSpace(d.Schluessel) == "" {
		return errors.New("Kein API-Schlüssel hinterlegt.")
	}
	c, err := d.client()
	if err != nil {
		return err
	}
	resp, raw, err := d.anfrage(ctx, c, http.MethodGet, "/dms/r/"+d.Repo+"/", "", nil, map[string]string{"Accept": "application/hal+json"})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return statusFehler(resp, raw)
	}
	return nil
}

// Eigenschaften baut die sourceProperties aus den Werten eines Protokolls.
func (d DMSApp) Eigenschaften(werte map[string]string) []map[string]any {
	keys := make([]string, 0, len(d.Felder))
	for k := range d.Felder {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []map[string]any{}
	for _, k := range keys {
		ziel := strings.TrimSpace(d.Felder[k])
		v := strings.TrimSpace(werte[k])
		if ziel == "" || v == "" {
			continue
		}
		out = append(out, map[string]any{"key": ziel, "values": []string{v}})
	}
	return out
}

// Ablegen lädt das PDF hoch und legt das Dokument an. Ergebnis: Dokument-ID.
func (d DMSApp) Ablegen(ctx context.Context, dateiname string, pdf []byte, werte map[string]string) (string, error) {
	if err := d.pruefeEinstellungen(); err != nil {
		return "", err
	}
	c, err := d.client()
	if err != nil {
		return "", err
	}
	resp, raw, err := d.anfrage(ctx, c, http.MethodPost, "/dms/r/"+d.Repo+"/blob/chunk/", "application/octet-stream", pdf, d.kopf())
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", errors.New("Hochladen: " + statusFehler(resp, raw).Error())
	}
	loc := resp.Header.Get("Location")
	if loc == "" || !strings.HasPrefix(loc, "/dms/r/"+d.Repo+"/blob/") {
		return "", errors.New("Hochladen: das DMS hat keinen gültigen Ort (Location) für die Datei geliefert.")
	}
	body, _ := json.Marshal(map[string]any{
		"filename":           dateiname,
		"sourceCategory":     d.Kategorie,
		"sourceId":           d.Quelle,
		"contentLocationUri": loc,
		"sourceProperties":   map[string]any{"properties": d.Eigenschaften(werte)},
	})
	resp, raw, err = d.anfrage(ctx, c, http.MethodPost, "/dms/r/"+d.Repo+"/o2m", "application/hal+json", body, d.kopf())
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", errors.New("Ablegen: " + statusFehler(resp, raw).Error())
	}
	return dokumentID(resp.Header.Get("Location"), d.Repo), nil
}

// dokumentID liest die ID aus „/dms/r/{repo}/o2m/{id}?sourceId=…“.
func dokumentID(loc, repo string) string {
	u, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	p := strings.TrimPrefix(u.Path, "/dms/r/"+repo+"/o2m/")
	if p == u.Path || strings.Contains(p, "/") {
		return ""
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`).MatchString(p) {
		return ""
	}
	return p
}
