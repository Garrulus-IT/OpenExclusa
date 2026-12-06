// SPDX-License-Identifier: AGPL-3.0-only

package protokoll

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Inhalt ist der feste Teil eines Protokolls (gespeichert als jsonb).
type Inhalt struct {
	Mandant     string    `json:"mandant,omitempty"`
	Schritte    []string  `json:"schritte,omitempty"`
	GruppenDazu []string  `json:"gruppen_dazu,omitempty"`
	GruppenWeg  []string  `json:"gruppen_weg,omitempty"`
	Von         string    `json:"von,omitempty"`
	Nach        string    `json:"nach,omitempty"`
	Auftraege   []Auftrag `json:"auftraege,omitempty"`
	Grund       string    `json:"grund,omitempty"`
	Hinweise    []string  `json:"hinweise,omitempty"`
	Automatisch bool      `json:"automatisch,omitempty"`
	VierAugen   *VierAug  `json:"vier_augen,omitempty"`
	Antrag      *Antrag   `json:"antrag,omitempty"`
	Mail        string    `json:"mail,omitempty"`
	Vorname     string    `json:"vorname,omitempty"`
	Nachname    string    `json:"nachname,omitempty"`
	Titel       string    `json:"titel,omitempty"`
	Programm    string    `json:"programm,omitempty"`
	// Geräte, die die Person beim Austritt laut OpenInventar noch hat;
	// GeraeteStand leer = abgefragt, sonst warum nicht.
	GeraeteOffen []string `json:"geraete_offen,omitempty"`
	GeraeteStand string   `json:"geraete_stand,omitempty"`
}

type Auftrag struct {
	Nummer        int64  `json:"nummer"`
	Dienstleister string `json:"dienstleister"`
	Text          string `json:"text"`
}

type VierAug struct {
	BeantragtVon  string `json:"beantragt_von"`
	BestaetigtVon string `json:"bestaetigt_von"`
}

type Antrag struct {
	Nummer         int64  `json:"nummer"`
	GestelltVon    string `json:"gestellt_von,omitempty"`
	EntschiedenVon string `json:"entschieden_von,omitempty"`
	Antwort        string `json:"antwort,omitempty"`
	// Aus einer Eintrittsmeldung von HR (ab 0.10.0).
	Mitteilung     int64    `json:"mitteilung,omitempty"`
	Quelle         string   `json:"quelle,omitempty"`
	ErfasstVon     string   `json:"erfasst_von,omitempty"`
	EingereichtVon string   `json:"eingereicht_von,omitempty"`
	AngenommenVon  string   `json:"angenommen_von,omitempty"`
	Angenommen     []string `json:"angenommen,omitempty"`
	Gestrichen     []string `json:"gestrichen,omitempty"`
}

// Protokoll: alles, was ins PDF kommt.
type Protokoll struct {
	Nummer         int64
	Art            string // eintritt, wechsel, austritt
	KontoID        string
	Name           string
	Anmeldename    string
	Personalnummer string
	Einheit        string
	Stichtag       time.Time
	ErstelltAm     time.Time
	ErstelltVon    string
	Ticket         string
	Inhalt         Inhalt
	Herausgeber    string // Name aus dem Erscheinungsbild (z. B. die Organisation)
	Akzent         *Farbe // Markenfarbe für die Kopflinie
}

// ArtText: Vorgangsart für Menschen.
func ArtText(art string) string {
	switch art {
	case "eintritt":
		return "Eintritt"
	case "wechsel":
		return "Wechsel"
	case "austritt":
		return "Austritt"
	}
	return art
}

// Pruefsumme über die festen Angaben (ohne PDF-Aufbau): SHA-256 hex.
func (p Protokoll) Pruefsumme() string {
	raw, _ := json.Marshal(struct {
		Nummer                                                   int64
		Art, Konto, Name, Login, Personalnummer, Einheit, Ticket string
		Stichtag, Erstellt                                       string
		Von                                                      string
		Inhalt                                                   Inhalt
	}{p.Nummer, p.Art, p.KontoID, p.Name, p.Anmeldename, p.Personalnummer, p.Einheit, p.Ticket,
		p.Stichtag.Format("2006-01-02"), p.ErstelltAm.UTC().Format(time.RFC3339), p.ErstelltVon, p.Inhalt})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// Dateiname für Ablage und Download.
func (p Protokoll) Dateiname() string {
	n := p.Anmeldename
	if n == "" {
		n = p.KontoID
	}
	n = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, n)
	return "Protokoll-" + strconv.FormatInt(p.Nummer, 10) + "-" + ArtText(p.Art) + "-" + n + ".pdf"
}

var berlin = func() *time.Location {
	l, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		return time.UTC
	}
	return l
}()

// PDF erzeugt das Protokoll.
func (p Protokoll) PDF() []byte {
	titel := ArtText(p.Art) + " – " + firstNonEmpty(p.Name, p.Anmeldename)
	d := neuesDokument("Protokoll Nr. "+strconv.FormatInt(p.Nummer, 10)+": "+titel, firstNonEmpty(p.Herausgeber, "OpenExclusa"), p.ErstelltAm)
	sum := p.Pruefsumme()
	d.fuss = func(seite, von int) string {
		return "Protokoll Nr. " + strconv.FormatInt(p.Nummer, 10) + " · erstellt mit " + firstNonEmpty(p.Inhalt.Programm, "OpenExclusa") +
			" · Prüfsumme (SHA-256) " + sum + " · Seite " + strconv.Itoa(seite) + " von " + strconv.Itoa(von)
	}

	// Kopf
	akzent := schwarz
	if p.Akzent != nil {
		akzent = *p.Akzent
	}
	d.text(rand, d.y, 9, true, grau, firstNonEmpty(p.Herausgeber, "OpenExclusa"))
	rechts := "Protokoll Nr. " + strconv.FormatInt(p.Nummer, 10)
	d.text(seiteB-rand-textBreite(rechts, 9, true), d.y, 9, true, grau, rechts)
	d.y -= 10
	d.strich(rand, seiteB-rand, d.y, 2.5, akzent)
	d.y -= 30
	d.text(rand, d.y, 20, true, schwarz, ArtText(p.Art))
	d.y -= 6
	d.absatz(rand, innenB, 14, false, schwarz, firstNonEmpty(p.Name, p.Anmeldename))
	d.y -= 14

	// Eckdaten
	zeilen := [][2]string{
		{"Vorgang", ArtText(p.Art) + " zum " + p.Stichtag.Format("02.01.2006")},
		{"Anmeldename", p.Anmeldename},
		{"Personalnummer", p.Personalnummer},
		{"Organisationseinheit", p.Einheit},
	}
	if p.Inhalt.Mail != "" {
		zeilen = append(zeilen, [2]string{"Mail", p.Inhalt.Mail})
	}
	if p.Inhalt.Titel != "" {
		zeilen = append(zeilen, [2]string{"Funktion", p.Inhalt.Titel})
	}
	ausgef := p.ErstelltAm.In(berlin).Format("02.01.2006, 15:04 Uhr")
	if p.Inhalt.Automatisch {
		zeilen = append(zeilen, [2]string{"Ausgeführt", ausgef + ", automatisch am Stichtag"}, [2]string{"Geplant von", p.ErstelltVon})
	} else {
		zeilen = append(zeilen, [2]string{"Ausgeführt", ausgef}, [2]string{"Ausgeführt von", p.ErstelltVon})
	}
	if v := p.Inhalt.VierAugen; v != nil {
		zeilen = append(zeilen, [2]string{"Vier Augen", "beantragt von " + v.BeantragtVon + ", bestätigt von " + v.BestaetigtVon})
	}
	if p.Ticket != "" {
		zeilen = append(zeilen, [2]string{"Ticket", p.Ticket})
	}
	if p.Inhalt.Mandant != "" {
		zeilen = append(zeilen, [2]string{"Mandant", p.Inhalt.Mandant})
	}
	zeilen = append(zeilen, [2]string{"Konto-ID", p.KontoID})
	d.tabelle(zeilen)

	if a := p.Inhalt.Antrag; a != nil {
		d.abschnitt("Antrag")
		t := "Antrag Nr. " + strconv.FormatInt(a.Nummer, 10)
		if a.GestelltVon != "" {
			t += ", gestellt von " + a.GestelltVon
		}
		if a.EntschiedenVon != "" {
			t += ", angenommen von " + a.EntschiedenVon
		}
		d.punkt(t)
		if a.Antwort != "" {
			d.punkt("Antwort: " + a.Antwort)
		}
		if a.Mitteilung > 0 {
			t := "Eintrittsmeldung Nr. " + strconv.FormatInt(a.Mitteilung, 10)
			if a.Quelle != "" {
				t += " (" + quelleText(a.Quelle) + ")"
			}
			if a.ErfasstVon != "" {
				t += ", erfasst von " + a.ErfasstVon
			}
			d.punkt(t)
		}
		if a.EingereichtVon != "" || a.AngenommenVon != "" {
			t := ""
			if a.EingereichtVon != "" {
				t = "Eingereicht von " + a.EingereichtVon
			}
			if a.AngenommenVon != "" {
				if t != "" {
					t += ", "
				}
				t += "angenommen von " + a.AngenommenVon
			}
			d.punkt(t)
		}
		for _, x := range a.Angenommen {
			d.punkt("Angenommen: " + x)
		}
		for _, x := range a.Gestrichen {
			d.punkt("Gestrichen: " + x)
		}
	}

	if len(p.Inhalt.Schritte) > 0 || p.Inhalt.Von != "" || len(p.Inhalt.GruppenDazu)+len(p.Inhalt.GruppenWeg) > 0 {
		d.abschnitt("Änderungen im Verzeichnis")
		if p.Inhalt.Von != "" || p.Inhalt.Nach != "" {
			d.punkt("Von " + p.Inhalt.Von + " nach " + p.Inhalt.Nach)
		}
		for _, s := range p.Inhalt.Schritte {
			d.punkt(s)
		}
		for _, g := range p.Inhalt.GruppenDazu {
			d.punkt("Gruppe hinzugefügt: " + g)
		}
		for _, g := range p.Inhalt.GruppenWeg {
			d.punkt("Gruppe entfernt: " + g)
		}
	}
	if len(p.Inhalt.Auftraege) > 0 {
		d.abschnitt("Aufträge an Dienstleister")
		for _, a := range p.Inhalt.Auftraege {
			d.punkt("Nr. " + strconv.FormatInt(a.Nummer, 10) + " an " + a.Dienstleister + ": " + a.Text)
		}
	}
	if len(p.Inhalt.GeraeteOffen) > 0 || p.Inhalt.GeraeteStand != "" {
		d.abschnitt("Geräte bei der Person (OpenInventar)")
		for _, g := range p.Inhalt.GeraeteOffen {
			d.punkt("Noch nicht zurück: " + g)
		}
		if p.Inhalt.GeraeteStand != "" {
			d.punkt(p.Inhalt.GeraeteStand)
		}
	}
	if p.Inhalt.Grund != "" {
		d.abschnitt("Grund")
		d.y -= 2
		d.absatz(rand, innenB, 10, false, schwarz, p.Inhalt.Grund)
	}
	if len(p.Inhalt.Hinweise) > 0 {
		d.abschnitt("Hinweise und Fehler")
		for _, h := range p.Inhalt.Hinweise {
			d.punkt(h)
		}
	}
	d.y -= 18
	d.platz(30)
	d.absatz(rand, innenB, 8.5, false, grau, "Dieses Protokoll ist maschinell erstellt und ohne Unterschrift gültig. Jede Aktion steht zusätzlich "+
		"im manipulationsgeschützten Audit-Protokoll von OpenExclusa. Die Prüfsumme unten bezieht sich auf die festen Angaben dieses Protokolls.")
	return d.bytes()
}

func (d *dokument) abschnitt(t string) {
	d.y -= 12
	d.platz(40)
	d.y -= 14
	d.text(rand, d.y, 12, true, schwarz, t)
	d.y -= 5
	d.strich(rand, seiteB-rand, d.y, 0.6, linie)
	d.y -= 2
}

func (d *dokument) punkt(t string) {
	zh := 10 * 1.38
	zeilen := umbrechen(t, innenB-14, 10, false)
	for i, z := range zeilen {
		d.platz(zh)
		d.y -= zh
		if i == 0 {
			d.text(rand+2, d.y, 10, false, grau, "•")
		}
		d.text(rand+14, d.y, 10, false, schwarz, z)
	}
}

func (d *dokument) tabelle(zeilen [][2]string) {
	const links = 130.0
	zh := 10 * 1.38
	for _, z := range zeilen {
		wert := z[1]
		if strings.TrimSpace(wert) == "" {
			wert = "–"
		}
		teile := umbrechen(wert, innenB-links, 10, false)
		d.platz(zh * float64(len(teile)))
		for i, t := range teile {
			d.y -= zh
			if i == 0 {
				d.text(rand, d.y, 10, false, grau, z[0])
			}
			d.text(rand+links, d.y, 10, false, schwarz, t)
		}
		d.y -= 3
		d.strich(rand, seiteB-rand, d.y, 0.4, linie)
	}
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}

func quelleText(q string) string {
	switch {
	case strings.HasPrefix(q, "maske"):
		return "Erfassung" + strings.TrimPrefix(q, "maske")
	case strings.HasPrefix(q, "import"):
		return "Datei" + strings.TrimPrefix(q, "import")
	case strings.HasPrefix(q, "postfach"):
		return "Postfach" + strings.TrimPrefix(q, "postfach")
	case strings.HasPrefix(q, "api"):
		return "Schnittstelle" + strings.TrimPrefix(q, "api")
	}
	return q
}
