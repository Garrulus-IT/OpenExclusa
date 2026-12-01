// SPDX-License-Identifier: AGPL-3.0-only

package protokoll

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Inventar ist die Anbindung an OpenInventar: welche Geräte eine Person hat
// und hatte (/api/ext/v1/personen/{objectGUID}/geraete, Schlüssel mit
// „Darf Personen abfragen“).
type Inventar struct {
	Ziel
}

// Leihe: ein Gerät bei einer Person; Zurueck leer = noch bei ihr.
type Leihe struct {
	ID         string     `json:"id"`
	Nummer     string     `json:"nummer"`
	Modell     string     `json:"modell"`
	Kategorie  string     `json:"kategorie"`
	Ausgegeben time.Time  `json:"ausgegeben"`
	Zurueck    *time.Time `json:"zurueck"`
	Adresse    string     `json:"adresse"`
}

// Geraete: Antwort zu einer Person.
type Geraete struct {
	Bekannt bool    `json:"bekannt"`
	Offen   int     `json:"offen"`
	Liste   []Leihe `json:"geraete"`
}

// OffeneText: noch ausgegebene Geräte für Protokoll und Ticket.
func (g Geraete) OffeneText() []string {
	var out []string
	for _, l := range g.Liste {
		if l.Zurueck == nil {
			out = append(out, strings.TrimSpace(l.Nummer+" · "+l.Kategorie+" · "+l.Modell))
		}
	}
	return out
}

// Pruefen fragt eine Kennung ab, die es nicht gibt: Antwort 200 heißt, der
// Schlüssel gilt und darf Personen abfragen.
func (i Inventar) Pruefen(ctx context.Context) error {
	_, err := i.Personengeraete(ctx, "00000000-0000-0000-0000-000000000000")
	return err
}

// Personengeraete: Geräte einer Person nach objectGUID.
func (i Inventar) Personengeraete(ctx context.Context, kennung string) (Geraete, error) {
	if strings.TrimSpace(i.Schluessel) == "" {
		return Geraete{}, errors.New("Kein API-Schlüssel hinterlegt.")
	}
	c, err := i.client()
	if err != nil {
		return Geraete{}, err
	}
	resp, raw, err := i.anfrage(ctx, c, http.MethodGet, "/api/ext/v1/personen/"+url.PathEscape(kennung)+"/geraete", "", nil,
		map[string]string{"Accept": "application/json"})
	if err != nil {
		return Geraete{}, err
	}
	if resp.StatusCode == http.StatusForbidden {
		return Geraete{}, errors.New("Der Schlüssel darf keine Personen abfragen (in OpenInventar „Darf Personen abfragen“ anhaken).")
	}
	if resp.StatusCode == http.StatusNotFound {
		return Geraete{}, errors.New("OpenInventar kennt die Abfrage nach Personen noch nicht (neuere Version nötig).")
	}
	if resp.StatusCode != http.StatusOK {
		return Geraete{}, statusFehler(resp, raw)
	}
	var g Geraete
	if err := json.Unmarshal(raw, &g); err != nil {
		return Geraete{}, errors.New("Antwort von OpenInventar nicht lesbar")
	}
	for k := range g.Liste {
		if !strings.HasPrefix(g.Liste[k].Adresse, "https://") {
			g.Liste[k].Adresse = ""
		}
	}
	return g, nil
}
