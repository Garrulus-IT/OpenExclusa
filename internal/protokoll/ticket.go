// SPDX-License-Identifier: AGPL-3.0-only

package protokoll

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// Pforte ist die Anbindung an OpenPforte (Ticketsystem) über
// /api/ext/v1/tickets mit einem API-Schlüssel (Recht „Tickets anlegen“).
type Pforte struct {
	Ziel
	Prioritaet string
}

// Ticket: Ergebnis des Anlegens.
type Ticket struct {
	Nummer  int64  `json:"nummer"`
	Adresse string `json:"adresse"`
}

// Pruefen: Schlüssel gültig? Ein Schlüssel nur zum Anlegen darf nicht lesen
// (403); das zählt als gültig.
func (p Pforte) Pruefen(ctx context.Context) error {
	if strings.TrimSpace(p.Schluessel) == "" {
		return errors.New("Kein API-Schlüssel hinterlegt.")
	}
	c, err := p.client()
	if err != nil {
		return err
	}
	resp, raw, err := p.anfrage(ctx, c, http.MethodGet, "/api/ext/v1/tickets?limit=1", "", nil, map[string]string{"Accept": "application/json"})
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusForbidden {
		return nil
	}
	return statusFehler(resp, raw)
}

// Anlegen legt ein Ticket an.
func (p Pforte) Anlegen(ctx context.Context, betreff, text string) (Ticket, error) {
	if strings.TrimSpace(p.Schluessel) == "" {
		return Ticket{}, errors.New("Kein API-Schlüssel hinterlegt.")
	}
	c, err := p.client()
	if err != nil {
		return Ticket{}, err
	}
	prio := p.Prioritaet
	if prio == "" {
		prio = "normal"
	}
	if r := []rune(betreff); len(r) > 200 {
		betreff = string(r[:199]) + "…"
	}
	if r := []rune(text); len(r) > 20000 {
		text = string(r[:19999]) + "…"
	}
	body, _ := json.Marshal(map[string]string{"betreff": betreff, "text": text, "prioritaet": prio, "quelle": "OpenExclusa"})
	resp, raw, err := p.anfrage(ctx, c, http.MethodPost, "/api/ext/v1/tickets", "application/json", body, map[string]string{"Accept": "application/json"})
	if err != nil {
		return Ticket{}, err
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return Ticket{}, statusFehler(resp, raw)
	}
	var t Ticket
	if err := json.Unmarshal(raw, &t); err != nil || t.Nummer <= 0 {
		return Ticket{}, errors.New("Antwort des Ticketsystems ohne Ticketnummer")
	}
	if !strings.HasPrefix(t.Adresse, "https://") {
		t.Adresse = ""
	}
	return t, nil
}
