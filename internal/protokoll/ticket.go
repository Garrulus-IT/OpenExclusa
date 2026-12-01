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

// Pforte ist die Anbindung an OpenPforte (Ticketsystem) über
// /api/ext/v1/tickets mit einem API-Schlüssel (Recht „Tickets anlegen“).
type Pforte struct {
	Ziel
	Prioritaet string
}

// Person: um wen es im Ticket geht (objectGUID und Name), nicht der Melder.
type Person struct {
	Kennung string `json:"kennung"`
	Name    string `json:"name"`
}

// TicketKurz: Ticket aus der Liste zu einer Person (ohne Texte und Melder).
type TicketKurz struct {
	Nummer     int64  `json:"nummer"`
	Betreff    string `json:"betreff"`
	Zustand    string `json:"zustand"`
	Prioritaet string `json:"prioritaet"`
	Team       string `json:"team"`
	Geaendert  string `json:"geaendert"`
	Adresse    string `json:"adresse"`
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

// Anlegen legt ein Ticket an, auf Wunsch mit Bezug auf eine Person. Kennt
// die Gegenstelle den Bezug noch nicht (OpenPforte vor dem Personenbezug
// lehnt unbekannte Felder mit 400 ab), geht das Ticket ohne ihn hinaus.
func (p Pforte) Anlegen(ctx context.Context, betreff, text string, person *Person) (Ticket, error) {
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
	in := map[string]any{"betreff": betreff, "text": text, "prioritaet": prio, "quelle": "OpenExclusa"}
	if person != nil && person.Kennung != "" && person.Name != "" {
		in["person"] = person
	}
	body, _ := json.Marshal(in)
	resp, raw, err := p.anfrage(ctx, c, http.MethodPost, "/api/ext/v1/tickets", "application/json", body, map[string]string{"Accept": "application/json"})
	if err == nil && resp.StatusCode == http.StatusBadRequest && in["person"] != nil {
		delete(in, "person")
		body, _ = json.Marshal(in)
		resp, raw, err = p.anfrage(ctx, c, http.MethodPost, "/api/ext/v1/tickets", "application/json", body, map[string]string{"Accept": "application/json"})
	}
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

// PruefenPerson: Darf der Schlüssel Tickets zu Personen lesen?
func (p Pforte) PruefenPerson(ctx context.Context) error {
	_, err := p.ZuPerson(ctx, "00000000-0000-0000-0000-000000000000")
	return err
}

// ZuPerson: Tickets mit Bezug auf eine Person (Recht „person_lesen“ am
// Schlüssel). Selbst gemeldete Tickets liefert OpenPforte so nicht.
func (p Pforte) ZuPerson(ctx context.Context, kennung string) ([]TicketKurz, error) {
	if strings.TrimSpace(p.Schluessel) == "" {
		return nil, errors.New("Kein API-Schlüssel hinterlegt.")
	}
	c, err := p.client()
	if err != nil {
		return nil, err
	}
	resp, raw, err := p.anfrage(ctx, c, http.MethodGet, "/api/ext/v1/tickets?limit=50&person="+url.QueryEscape(kennung), "", nil,
		map[string]string{"Accept": "application/json"})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, errors.New("Der Schlüssel darf keine Tickets zu Personen lesen (Recht „Tickets zu einer Person lesen“ in OpenPforte).")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, statusFehler(resp, raw)
	}
	var out struct {
		Tickets []TicketKurz `json:"tickets"`
		Person  string       `json:"person"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("Antwort des Ticketsystems nicht lesbar")
	}
	// Ältere OpenPforte übergeht ?person= und liefert alle Tickets; die
	// neue nennt die Kennung zurück.
	if !strings.EqualFold(out.Person, kennung) {
		return nil, errors.New("Das Ticketsystem kennt den Bezug auf Personen noch nicht (neuere OpenPforte nötig).")
	}
	for i := range out.Tickets {
		if !strings.HasPrefix(out.Tickets[i].Adresse, "https://") {
			out.Tickets[i].Adresse = ""
		}
	}
	return out.Tickets, nil
}
