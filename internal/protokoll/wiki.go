// SPDX-License-Identifier: AGPL-3.0-only

package protokoll

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Chronik ist die Anbindung an OpenChronik (Wiki): passende Anleitungen.
// Personendaten gehen nicht hin; gesucht wird nach Organisationseinheit und
// Vorgang. Format wie OpenPforte es nutzt (/api/v1/wissen/suche).
type Chronik struct {
	Ziel
	Mandant string // Kennung des Mandanten in OpenChronik, leer = alle des Schlüssels
}

// Seite: Treffer aus dem Wiki.
type Seite struct {
	Titel   string `json:"titel"`
	Bereich string `json:"bereich"`
	Adresse string `json:"adresse"`
	Auszug  string `json:"auszug"`
}

func (w Chronik) holen(ctx context.Context, pfad string, q url.Values, out any) error {
	if strings.TrimSpace(w.Schluessel) == "" {
		return errors.New("Kein API-Schlüssel hinterlegt.")
	}
	c, err := w.client()
	if err != nil {
		return err
	}
	if w.Mandant != "" {
		q.Set("mandant", w.Mandant)
	}
	if len(q) > 0 {
		pfad += "?" + q.Encode()
	}
	resp, raw, err := w.anfrage(ctx, c, http.MethodGet, pfad, "", nil, map[string]string{"Accept": "application/json"})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return statusFehler(resp, raw)
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		return errors.New("Antwort von OpenChronik nicht lesbar")
	}
	return nil
}

// Pruefen: Schlüssel gültig?
func (w Chronik) Pruefen(ctx context.Context) error {
	return w.holen(ctx, "/api/v1/wissen/mandanten", url.Values{}, nil)
}

// Suche: bis zu limit Seiten zum Suchtext.
func (w Chronik) Suche(ctx context.Context, text string, limit int) ([]Seite, error) {
	if r := []rune(strings.TrimSpace(text)); len(r) > 200 {
		text = string(r[:200])
	}
	var out struct {
		Treffer []Seite `json:"treffer"`
	}
	if err := w.holen(ctx, "/api/v1/wissen/suche", url.Values{"q": {text}, "limit": {itoa(int64(limit))}}, &out); err != nil {
		return nil, err
	}
	if len(out.Treffer) > limit {
		out.Treffer = out.Treffer[:limit]
	}
	for i := range out.Treffer {
		if !strings.HasPrefix(out.Treffer[i].Adresse, "https://") {
			out.Treffer[i].Adresse = ""
		}
		if r := []rune(out.Treffer[i].Auszug); len(r) > 300 {
			out.Treffer[i].Auszug = string(r[:300]) + "…"
		}
	}
	return out.Treffer, nil
}
