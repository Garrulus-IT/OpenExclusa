// SPDX-License-Identifier: AGPL-3.0-only

package server

// Protokolle zu Eintritt, Wechsel und Austritt (Migration 0013): Nach jedem
// ausgeführten Vorgang entsteht ein Protokoll. Das PDF erzeugt
// internal/protokoll aus dem gespeicherten Inhalt. Der Hintergrundlauf legt
// es im DMS ab (nach zehn Minuten Bearbeitungsfrist) und legt
// auf Wunsch ein Ticket in OpenPforte an. Beides wird bei Fehlern mit
// wachsendem Abstand wiederholt.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/i18n"
	"github.com/garrulus-it/openexclusa/internal/marke"
	"github.com/garrulus-it/openexclusa/internal/protokoll"
	"github.com/garrulus-it/openexclusa/internal/version"
)

func (s *Server) protocolRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}/protokolle", protected(s.handleProtocolList))
	mux.Handle("GET /api/v1/ad/{mandant}/protokolle/{id}", protected(s.handleProtocolGet))
	mux.Handle("GET /api/v1/ad/{mandant}/protokolle/{id}/pdf", protected(s.handleProtocolPDF))
	mux.Handle("PUT /api/v1/ad/{mandant}/protokolle/{id}", protected(s.handleProtocolEdit))
	mux.Handle("POST /api/v1/ad/{mandant}/protokolle/{id}/senden", protected(s.handleProtocolResend))
	mux.Handle("GET /api/v1/ad/{mandant}/anbindungen", protected(s.handleLinksGet))
	mux.Handle("PUT /api/v1/ad/{mandant}/anbindungen", protected(s.handleLinksSave))
	mux.Handle("POST /api/v1/ad/{mandant}/anbindungen/pruefen", protected(s.handleLinksTest))
	mux.Handle("GET /api/v1/ad/{mandant}/konten/{id}/akte", protected(s.handlePersonRecord))
}

func (s *Server) linkKey() []byte { return deriveKey(s.boxKey, "openexclusa anbindung v1") }

// Der Schlüssel ist an Mandant, Ziel und Adresse gebunden: Wer die Adresse
// in der Datenbank umbiegt, bekommt den Schlüssel nicht mitgeschickt.
func linkAAD(tenant, ziel, adresse string) []byte {
	return []byte("openexclusa anbindung v1|" + tenant + "|" + ziel + "|" + adresse)
}

// --- Protokoll anlegen -------------------------------------------------------

// recordProtocol legt nach einem ausgeführten Vorgang das Protokoll an.
// Fehler werden nur protokolliert: Der Vorgang im Verzeichnis gilt.
func (s *Server) recordProtocol(ctx context.Context, userID string, c *adContext, art string, a ad.Account, day time.Time, inh protokoll.Inhalt) {
	ctx = context.WithoutCancel(ctx)
	var tname string
	s.svc.QueryRow(ctx, `SELECT tenant_name FROM openexclusa.mail_tenant_settings($1)`, c.Tenant).Scan(&tname)
	inh.Mandant = tname
	inh.Programm = "OpenExclusa " + version.Version
	inh.Mail, inh.Titel = a.Mail, a.Title
	inh.Vorname, inh.Nachname = a.GivenName, a.Surname
	if art == "austritt" {
		inh.GeraeteOffen, inh.GeraeteStand = s.openDevices(ctx, c.Tenant, a.GUID)
	}
	var requested *string
	if ap := approvalFrom(ctx); ap != nil && uuidPattern.MatchString(ap.RequestedBy) {
		requested = &ap.RequestedBy
	}
	var von *string
	if uuidPattern.MatchString(userID) {
		von = &userID
	}
	var id string
	err := s.svc.QueryRow(ctx, `SELECT id::text FROM openexclusa.ad_protokoll_anlegen($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		c.Tenant, art, strings.ToLower(a.GUID), firstNonEmpty(a.Name, a.Login), a.Login, a.EmployeeID, ouOf(a), day, von, requested, inh).Scan(&id)
	if err != nil {
		slog.Warn("protokoll", "art", art, "fehler", err)
		return
	}
	s.wakeMail()
}

// openDevices: Was hat die Person laut OpenInventar noch? Nur wenn die
// Anbindung an ist; ein Ausfall hält den Austritt nicht auf, er steht als
// Hinweis im Protokoll.
func (s *Server) openDevices(ctx context.Context, tenant, guid string) ([]string, string) {
	l, err := s.loadLinks(ctx, tenant)
	if err != nil || !l.InvAktiv || guid == "" {
		return nil, ""
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	g, err := s.inventarFor(l).Personengeraete(cctx, strings.ToLower(guid))
	if err != nil {
		return nil, "OpenInventar nicht abgefragt: " + err.Error()
	}
	if !g.Bekannt {
		return nil, "OpenInventar kennt die Person nicht (keine Geräte über das Verzeichnis ausgegeben)."
	}
	open := g.OffeneText()
	if len(open) == 0 {
		return nil, "Keine Geräte mehr bei der Person."
	}
	return open, ""
}

// Texte für die Schritte des Austritts.
func exitSteps(steps []string, day time.Time) []string {
	var out []string
	for _, st := range steps {
		switch st {
		case "ablauf":
			out = append(out, "Ablaufdatum des Kontos auf den "+day.Format("02.01.2006")+" gesetzt")
		case "beschreibung":
			out = append(out, "Vermerk „Austritt "+day.Format("02.01.2006")+"“ in der Beschreibung")
		case "deaktiviert":
			out = append(out, "Konto deaktiviert")
		default:
			out = append(out, st)
		}
	}
	return out
}

// dnName: Wert der ersten Komponente eines DN (CN=Gruppe,OU=… → Gruppe).
func dnName(dn string) string {
	first := dn
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			first = dn[:i]
			break
		}
	}
	if _, v, ok := strings.Cut(first, "="); ok {
		return strings.ReplaceAll(v, `\`, "")
	}
	return dn
}

func dnNames(dns []string) []string {
	out := make([]string, 0, len(dns))
	for _, d := range dns {
		out = append(out, dnName(d))
	}
	return out
}

// dnPath: OUs eines DN von außen nach innen (A › B › C).
func dnPath(dn string) string {
	return ouOf(ad.Account{OU: dn})
}

// --- Hintergrundlauf: ans DMS und ans Ticketsystem ---------------------------

type linkRow struct {
	Tenant                                   string
	DMSAktiv                                 bool
	DMSURL, DMSRepo, DMSQuelle, DMSKategorie string
	DMSFelder                                map[string]string
	DMSArten                                 []string
	DMSCA                                    string
	DMSKey                                   []byte
	TicketAktiv                              bool
	TicketURL                                string
	TicketArten                              []string
	TicketPrio, TicketLink, TicketCA         string
	TicketKey                                []byte
	InvAktiv                                 bool
	InvURL, InvCA                            string
	InvKey                                   []byte
	WikiAktiv                                bool
	WikiURL, WikiMandant, WikiSuche, WikiCA  string
	WikiKey                                  []byte
	FristMonate                              int
}

func (s *Server) loadLinks(ctx context.Context, tenant string) (*linkRow, error) {
	var l linkRow
	var felder map[string]any
	err := s.svc.QueryRow(ctx, `SELECT tenant_id::text, dms_aktiv, dms_url, dms_repo, dms_quelle, dms_kategorie, dms_felder, dms_arten, dms_ca_pem,
			dms_schluessel_enc, ticket_aktiv, ticket_url, ticket_arten, ticket_prioritaet, ticket_link, ticket_ca_pem, ticket_schluessel_enc,
			inventar_aktiv, inventar_url, inventar_ca_pem, inventar_schluessel_enc, wiki_aktiv, wiki_url, wiki_mandant, wiki_suche, wiki_ca_pem,
			wiki_schluessel_enc, akte_frist_monate
		FROM openexclusa.ad_anbindung_lesen($1)`, tenant).Scan(&l.Tenant, &l.DMSAktiv, &l.DMSURL, &l.DMSRepo, &l.DMSQuelle, &l.DMSKategorie,
		&felder, &l.DMSArten, &l.DMSCA, &l.DMSKey, &l.TicketAktiv, &l.TicketURL, &l.TicketArten, &l.TicketPrio, &l.TicketLink, &l.TicketCA, &l.TicketKey,
		&l.InvAktiv, &l.InvURL, &l.InvCA, &l.InvKey, &l.WikiAktiv, &l.WikiURL, &l.WikiMandant, &l.WikiSuche, &l.WikiCA, &l.WikiKey, &l.FristMonate)
	if errors.Is(err, pgx.ErrNoRows) {
		return &linkRow{Tenant: tenant, DMSQuelle: "/openexclusa/protokolle", TicketPrio: "normal", DMSFelder: map[string]string{},
			WikiSuche: "{einheit}", FristMonate: 12}, nil
	}
	if err != nil {
		return nil, err
	}
	l.DMSFelder = map[string]string{}
	for k, v := range felder {
		if s, ok := v.(string); ok {
			l.DMSFelder[k] = s
		}
	}
	return &l, nil
}

func (s *Server) openLinkKey(tenant, ziel, adresse string, enc []byte) string {
	if len(enc) == 0 {
		return ""
	}
	k, err := auth.Open(s.linkKey(), enc, linkAAD(tenant, ziel, adresse))
	if err != nil {
		return ""
	}
	return string(k)
}

func (s *Server) dmsFor(l *linkRow) protokoll.DMSApp {
	return protokoll.DMSApp{Ziel: protokoll.Ziel{URL: l.DMSURL, Schluessel: s.openLinkKey(l.Tenant, "dms", l.DMSURL, l.DMSKey), CAPEM: l.DMSCA,
		Waehler: protokoll.Waehler(s.ldapDial(""))}, Repo: l.DMSRepo, Quelle: l.DMSQuelle, Kategorie: l.DMSKategorie, Felder: l.DMSFelder}
}

func (s *Server) pforteFor(l *linkRow) protokoll.Pforte {
	return protokoll.Pforte{Ziel: protokoll.Ziel{URL: l.TicketURL, Schluessel: s.openLinkKey(l.Tenant, "ticket", l.TicketURL, l.TicketKey),
		CAPEM: l.TicketCA, Waehler: protokoll.Waehler(s.ldapDial(""))}, Prioritaet: l.TicketPrio}
}

func (s *Server) inventarFor(l *linkRow) protokoll.Inventar {
	return protokoll.Inventar{Ziel: protokoll.Ziel{URL: l.InvURL, Schluessel: s.openLinkKey(l.Tenant, "inventar", l.InvURL, l.InvKey),
		CAPEM: l.InvCA, Waehler: protokoll.Waehler(s.ldapDial(""))}}
}

func (s *Server) wikiFor(l *linkRow) protokoll.Chronik {
	return protokoll.Chronik{Ziel: protokoll.Ziel{URL: l.WikiURL, Schluessel: s.openLinkKey(l.Tenant, "wiki", l.WikiURL, l.WikiKey),
		CAPEM: l.WikiCA, Waehler: protokoll.Waehler(s.ldapDial(""))}, Mandant: l.WikiMandant}
}

type protoRow struct {
	ID, Tenant, Art, KontoID, Name, Login, Personalnummer, Einheit string
	Nummer                                                         int64
	Stichtag, ErstelltAm                                           time.Time
	ErstelltVon                                                    string
	Inhalt                                                         protokoll.Inhalt
	Ticket                                                         string
	DMSStatus, DMSID, DMSSHA, DMSFehler                            string
	DMSAm                                                          *time.Time
	DMSNaechster                                                   time.Time
	TicketStatus, TicketAdresse, TicketFehler                      string
	TicketNummer                                                   *int64
}

const protoCols = `id::text, tenant_id::text, nummer, art, konto_id, konto_name, anmeldename, personalnummer, einheit, stichtag, erstellt_am,
	erstellt_von_name, inhalt, ticket, dms_status, dms_id, dms_pdf_sha256, dms_fehler, dms_gesendet_am, dms_naechster, ticket_status, ticket_adresse,
	ticket_fehler, ticket_nummer`

func scanProto(row pgx.Row) (protoRow, error) {
	var p protoRow
	err := row.Scan(&p.ID, &p.Tenant, &p.Nummer, &p.Art, &p.KontoID, &p.Name, &p.Login, &p.Personalnummer, &p.Einheit, &p.Stichtag, &p.ErstelltAm,
		&p.ErstelltVon, &p.Inhalt, &p.Ticket, &p.DMSStatus, &p.DMSID, &p.DMSSHA, &p.DMSFehler, &p.DMSAm, &p.DMSNaechster, &p.TicketStatus,
		&p.TicketAdresse, &p.TicketFehler, &p.TicketNummer)
	return p, err
}

func (s *Server) protocolDoc(ctx context.Context, p protoRow) protokoll.Protokoll {
	doc := protokoll.Protokoll{Nummer: p.Nummer, Art: p.Art, KontoID: p.KontoID, Name: p.Name, Anmeldename: p.Login, Personalnummer: p.Personalnummer,
		Einheit: p.Einheit, Stichtag: p.Stichtag, ErstelltAm: p.ErstelltAm, ErstelltVon: p.ErstelltVon, Ticket: p.Ticket, Inhalt: p.Inhalt}
	if wk, err := s.brandFor(ctx, p.Tenant); err == nil {
		doc.Herausgeber = firstNonEmpty(strings.TrimSpace(wk.Name), "OpenExclusa")
		if c, err := marke.ParseHex(wk.Markenfarbe); err == nil {
			doc.Akzent = &protokoll.Farbe{R: c.R, G: c.G, B: c.B}
		}
	}
	return doc
}

func protocolValues(p protoRow) map[string]string {
	return map[string]string{
		"nummer": strconv.FormatInt(p.Nummer, 10), "vorgang": protokoll.ArtText(p.Art), "stichtag": p.Stichtag.Format("2006-01-02"),
		"name": p.Name, "vorname": p.Inhalt.Vorname, "nachname": p.Inhalt.Nachname, "anmeldename": p.Login, "personalnummer": p.Personalnummer,
		"einheit": p.Einheit, "ticket": p.Ticket, "konto_id": p.KontoID, "mail": p.Inhalt.Mail,
	}
}

func (s *Server) protocolURL(p protoRow) string {
	return strings.TrimRight(s.cfg.BaseURL.String(), "/") + "/protokolle?mandant=" + p.Tenant + "&id=" + p.ID
}

// ticketText: Betreff und Text des Tickets zum Protokoll.
func (s *Server) ticketText(p protoRow) (string, string) {
	betreff := protokoll.ArtText(p.Art) + ": " + firstNonEmpty(p.Name, p.Login)
	if p.Login != "" && p.Login != p.Name {
		betreff += " (" + p.Login + ")"
	}
	betreff += " zum " + p.Stichtag.Format("02.01.2006")
	var b strings.Builder
	b.WriteString("Protokoll Nr. " + strconv.FormatInt(p.Nummer, 10) + " aus OpenExclusa\n\n")
	b.WriteString(protokoll.ArtText(p.Art) + ": " + firstNonEmpty(p.Name, p.Login) + "\n")
	b.WriteString("Anmeldename: " + p.Login + "\n")
	if p.Personalnummer != "" {
		b.WriteString("Personalnummer: " + p.Personalnummer + "\n")
	}
	b.WriteString("Organisationseinheit: " + p.Einheit + "\n")
	b.WriteString("Stichtag: " + p.Stichtag.Format("02.01.2006") + "\n")
	b.WriteString("Ausgeführt von: " + firstNonEmpty(p.ErstelltVon, "automatisch") + "\n")
	if p.Inhalt.Von != "" || p.Inhalt.Nach != "" {
		b.WriteString("Von " + p.Inhalt.Von + " nach " + p.Inhalt.Nach + "\n")
	}
	if len(p.Inhalt.Schritte)+len(p.Inhalt.GruppenDazu)+len(p.Inhalt.GruppenWeg) > 0 {
		b.WriteString("\nÄnderungen im Verzeichnis:\n")
		for _, x := range p.Inhalt.Schritte {
			b.WriteString("- " + x + "\n")
		}
		for _, x := range p.Inhalt.GruppenDazu {
			b.WriteString("- Gruppe hinzugefügt: " + x + "\n")
		}
		for _, x := range p.Inhalt.GruppenWeg {
			b.WriteString("- Gruppe entfernt: " + x + "\n")
		}
	}
	if len(p.Inhalt.Auftraege) > 0 {
		b.WriteString("\nAufträge an Dienstleister:\n")
		for _, a := range p.Inhalt.Auftraege {
			b.WriteString("- Nr. " + strconv.FormatInt(a.Nummer, 10) + " an " + a.Dienstleister + ": " + a.Text + "\n")
		}
	}
	if len(p.Inhalt.GeraeteOffen) > 0 || p.Inhalt.GeraeteStand != "" {
		b.WriteString("\nGeräte bei der Person (OpenInventar):\n")
		for _, x := range p.Inhalt.GeraeteOffen {
			b.WriteString("- noch nicht zurück: " + x + "\n")
		}
		if p.Inhalt.GeraeteStand != "" {
			b.WriteString("- " + p.Inhalt.GeraeteStand + "\n")
		}
	}
	if len(p.Inhalt.Hinweise) > 0 {
		b.WriteString("\nHinweise und Fehler:\n")
		for _, x := range p.Inhalt.Hinweise {
			b.WriteString("- " + x + "\n")
		}
	}
	b.WriteString("\nProtokoll in OpenExclusa: " + s.protocolURL(p) + "\n")
	return betreff, b.String()
}

// DeliverProtocols: fällige Übergaben an DMS und Ticketsystem.
func (s *Server) DeliverProtocols(ctx context.Context) error {
	links := map[string]*linkRow{}
	get := func(tenant string) (*linkRow, error) {
		if l, ok := links[tenant]; ok {
			return l, nil
		}
		l, err := s.loadLinks(ctx, tenant)
		if err == nil {
			links[tenant] = l
		}
		return l, err
	}
	for _, ziel := range []string{"dms", "ticket"} {
		rows, err := s.svc.Query(ctx, `SELECT `+protoCols+` FROM openexclusa.ad_protokolle_faellig($1, 10)`, ziel)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (protoRow, error) { return scanProto(r) })
		if err != nil {
			return err
		}
		for _, p := range list {
			l, err := get(p.Tenant)
			if err != nil {
				return err
			}
			var ok bool
			var msg, dmsID, sha, tURL string
			var tNr *int64
			cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			switch ziel {
			case "dms":
				if !l.DMSAktiv {
					msg = "Die Anbindung an das DMS ist abgeschaltet oder nicht eingerichtet."
					break
				}
				doc := s.protocolDoc(cctx, p)
				pdf := doc.PDF()
				h := sha256.Sum256(pdf)
				sha = hex.EncodeToString(h[:])
				dmsID, err = s.dmsFor(l).Ablegen(cctx, doc.Dateiname(), pdf, protocolValues(p))
				ok = err == nil
				if err != nil {
					msg = err.Error()
				}
			case "ticket":
				if !l.TicketAktiv {
					msg = "Die Anbindung an das Ticketsystem ist abgeschaltet oder nicht eingerichtet."
					break
				}
				betreff, text := s.ticketText(p)
				var person *protokoll.Person
				if p.Name != "" || p.Login != "" {
					person = &protokoll.Person{Kennung: p.KontoID, Name: firstNonEmpty(p.Name, p.Login)}
				}
				t, err := s.pforteFor(l).Anlegen(cctx, betreff, text, person)
				ok = err == nil
				if err != nil {
					msg = err.Error()
				} else {
					tNr, tURL = &t.Nummer, t.Adresse
				}
			}
			cancel()
			if !ok {
				slog.Warn("protokoll übergabe", "ziel", ziel, "nummer", p.Nummer, "fehler", msg)
			}
			if _, err := s.svc.Exec(ctx, `SELECT openexclusa.ad_protokoll_ergebnis($1, $2, $3, $4, $5, $6, $7, $8)`,
				p.ID, ziel, ok, cutUTF8(msg, 500), dmsID, sha, tNr, tURL); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- API: Protokolle ---------------------------------------------------------

type protoView struct {
	ID             string            `json:"id"`
	Nummer         int64             `json:"nummer"`
	Art            string            `json:"art"`
	KontoID        string            `json:"konto_id"`
	Name           string            `json:"name"`
	Anmeldename    string            `json:"anmeldename"`
	Personalnummer string            `json:"personalnummer"`
	Einheit        string            `json:"einheit"`
	Stichtag       string            `json:"stichtag"`
	ErstelltAm     time.Time         `json:"erstellt_am"`
	ErstelltVon    string            `json:"erstellt_von"`
	Ticket         string            `json:"ticket"`
	TicketLink     string            `json:"ticket_link,omitempty"`
	DMSStatus      string            `json:"dms_status"`
	DMSID          string            `json:"dms_id,omitempty"`
	DMSSHA         string            `json:"dms_sha256,omitempty"`
	DMSAm          *time.Time        `json:"dms_gesendet_am,omitempty"`
	DMSNaechster   *time.Time        `json:"dms_naechster,omitempty"`
	DMSFehler      string            `json:"dms_fehler,omitempty"`
	TicketStatus   string            `json:"ticket_status"`
	TicketNummer   *int64            `json:"ticket_nummer,omitempty"`
	TicketAdresse  string            `json:"ticket_adresse,omitempty"`
	TicketFehler   string            `json:"ticket_fehler,omitempty"`
	Inhalt         *protokoll.Inhalt `json:"inhalt,omitempty"`
	Pruefsumme     string            `json:"pruefsumme,omitempty"`
}

func viewOf(p protoRow, linkTpl string, full bool) protoView {
	v := protoView{ID: p.ID, Nummer: p.Nummer, Art: p.Art, KontoID: p.KontoID, Name: p.Name, Anmeldename: p.Login, Personalnummer: p.Personalnummer,
		Einheit: p.Einheit, Stichtag: p.Stichtag.Format(dayFormat), ErstelltAm: p.ErstelltAm, ErstelltVon: p.ErstelltVon, Ticket: p.Ticket,
		DMSStatus: p.DMSStatus, DMSID: p.DMSID, DMSSHA: p.DMSSHA, DMSAm: p.DMSAm, DMSFehler: p.DMSFehler, TicketStatus: p.TicketStatus,
		TicketNummer: p.TicketNummer, TicketAdresse: p.TicketAdresse, TicketFehler: p.TicketFehler}
	if p.DMSStatus == "offen" || p.DMSStatus == "fehler" {
		t := p.DMSNaechster
		v.DMSNaechster = &t
	}
	if p.Ticket != "" && linkTpl != "" {
		v.TicketLink = strings.ReplaceAll(linkTpl, "{nummer}", url.PathEscape(p.Ticket))
	}
	if p.TicketAdresse != "" && p.TicketNummer != nil && strconv.FormatInt(*p.TicketNummer, 10) == p.Ticket {
		v.TicketLink = p.TicketAdresse
	}
	if full {
		in := p.Inhalt
		v.Inhalt = &in
	}
	return v
}

// ticketLinkTemplate: Vorlage für Verweise (eigene oder aus der Adresse von
// OpenPforte abgeleitet), für alle mit Lesezugriff.
func (s *Server) ticketLinkTemplate(ctx context.Context, tenant string) string {
	l, err := s.loadLinks(ctx, tenant)
	if err != nil {
		return ""
	}
	if l.TicketLink != "" {
		return l.TicketLink
	}
	if l.TicketURL != "" {
		return strings.TrimRight(l.TicketURL, "/") + "/tickets/{nummer}"
	}
	return ""
}

func (s *Server) handleProtocolList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	q := r.URL.Query()
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	konto := strings.ToLower(q.Get("konto"))
	if konto != "" {
		if _, err := ad.ParseGUID(konto); err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
	}
	art, status, text := q.Get("art"), q.Get("status"), strings.TrimSpace(q.Get("suche"))
	if (art != "" && art != "eintritt" && art != "wechsel" && art != "austritt") ||
		(status != "" && status != "offen" && status != "fehler" && status != "gesendet") || utf8.RuneCountInString(text) > 100 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	var before int64
	if v := q.Get("vor"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
			return
		}
		before = n
	}
	tpl := s.ticketLinkTemplate(r.Context(), tenant)
	s.handle(w, r, "protokolle", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `SELECT `+protoCols+` FROM openexclusa.ad_protokolle
			WHERE tenant_id = $1 AND ($2 = '' OR konto_id = $2) AND ($3 = '' OR art = $3)
			  AND ($4 = '' OR ($4 = 'offen' AND (dms_status = 'offen' OR ticket_status = 'offen'))
			               OR ($4 = 'fehler' AND (dms_status IN ('fehler', 'aufgegeben') OR ticket_status IN ('fehler', 'aufgegeben')))
			               OR ($4 = 'gesendet' AND dms_status = 'gesendet'))
			  AND ($5 = '' OR konto_name ILIKE '%' || $5 || '%' OR anmeldename ILIKE '%' || $5 || '%' OR personalnummer = $5
			       OR ticket = $5 OR nummer::text = $5)
			  AND ($6 = 0 OR nummer < $6)
			ORDER BY nummer DESC LIMIT 100`, tenant, konto, art, status, likeEscape(text), before)
		if err != nil {
			return 0, nil, err
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (protoView, error) {
			p, err := scanProto(r)
			return viewOf(p, tpl, false), err
		})
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"protokolle": list}, nil
	})
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (s *Server) loadProtocol(ctx context.Context, userID, tenant, id string) (protoRow, error) {
	var p protoRow
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		var err error
		p, err = scanProto(tx.QueryRow(ctx, `SELECT `+protoCols+` FROM openexclusa.ad_protokolle WHERE id = $1 AND tenant_id = $2`, id, tenant))
		return err
	})
	return p, err
}

func (s *Server) handleProtocolGet(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	p, err := s.loadProtocol(r.Context(), sessionFrom(r.Context()).UserID, tenant, id)
	if err != nil {
		writeDBError(w, "protokoll", err)
		return
	}
	v := viewOf(p, s.ticketLinkTemplate(r.Context(), tenant), true)
	v.Pruefsumme = s.protocolDoc(r.Context(), p).Pruefsumme()
	writeJSON(w, http.StatusOK, map[string]any{"protokoll": v})
}

func (s *Server) handleProtocolPDF(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	p, err := s.loadProtocol(r.Context(), sessionFrom(r.Context()).UserID, tenant, id)
	if err != nil {
		writeDBError(w, "protokoll", err)
		return
	}
	doc := s.protocolDoc(r.Context(), p)
	pdf := doc.PDF()
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+doc.Dateiname()+`"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(pdf)
}

var ticketRef = regexp.MustCompile(`^[A-Za-z0-9#._/-]{0,50}$`)

func (s *Server) handleProtocolEdit(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Ticket         string `json:"ticket"`
		Personalnummer string `json:"personalnummer"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Ticket, in.Personalnummer = strings.TrimSpace(in.Ticket), strings.TrimSpace(in.Personalnummer)
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || !ticketRef.MatchString(in.Ticket) ||
		utf8.RuneCountInString(in.Personalnummer) > 50 || strings.ContainsFunc(in.Personalnummer, isControl) {
		writeError(w, http.StatusBadRequest, "Ticket bitte als Nummer oder Kennung ohne Leerzeichen (höchstens 50 Zeichen), Personalnummer höchstens 50 Zeichen.")
		return
	}
	s.handle(w, r, "protokoll", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var t string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_protokolle WHERE id = $1`, id).Scan(&t); err != nil {
			return 0, nil, err
		}
		if t != tenant {
			return 0, nil, errNotFound
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_protokoll_bearbeiten($1, $2, $3)`, id, in.Ticket, in.Personalnummer)
		return http.StatusOK, map[string]string{"zustand": "ok"}, err
	})
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func (s *Server) handleProtocolResend(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Ziel string `json:"ziel"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || (in.Ziel != "dms" && in.Ziel != "ticket") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	if s.handle(w, r, "protokoll", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var t string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_protokolle WHERE id = $1`, id).Scan(&t); err != nil {
			return 0, nil, err
		}
		if t != tenant {
			return 0, nil, errNotFound
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_protokoll_erneut($1, $2)`, id, in.Ziel)
		return http.StatusOK, map[string]string{"zustand": "ok"}, err
	}) {
		s.wakeMail()
	}
}

// --- API: Anbindungen --------------------------------------------------------

type linkView struct {
	DMSAktiv      bool              `json:"dms_aktiv"`
	DMSURL        string            `json:"dms_url"`
	DMSRepo       string            `json:"dms_repo"`
	DMSQuelle     string            `json:"dms_quelle"`
	DMSKategorie  string            `json:"dms_kategorie"`
	DMSFelder     map[string]string `json:"dms_felder"`
	DMSArten      []string          `json:"dms_arten"`
	DMSCA         string            `json:"dms_ca_pem"`
	DMSSchluessel *string           `json:"dms_schluessel,omitempty"`
	DMSHatKey     bool              `json:"dms_schluessel_da"`
	TicketAktiv   bool              `json:"ticket_aktiv"`
	TicketURL     string            `json:"ticket_url"`
	TicketArten   []string          `json:"ticket_arten"`
	TicketPrio    string            `json:"ticket_prioritaet"`
	TicketLink    string            `json:"ticket_link"`
	TicketCA      string            `json:"ticket_ca_pem"`
	TicketKey     *string           `json:"ticket_schluessel,omitempty"`
	TicketHatKey  bool              `json:"ticket_schluessel_da"`
	InvAktiv      bool              `json:"inventar_aktiv"`
	InvURL        string            `json:"inventar_url"`
	InvCA         string            `json:"inventar_ca_pem"`
	InvKey        *string           `json:"inventar_schluessel,omitempty"`
	InvHatKey     bool              `json:"inventar_schluessel_da"`
	WikiAktiv     bool              `json:"wiki_aktiv"`
	WikiURL       string            `json:"wiki_url"`
	WikiMandant   string            `json:"wiki_mandant"`
	WikiSuche     string            `json:"wiki_suche"`
	WikiCA        string            `json:"wiki_ca_pem"`
	WikiKey       *string           `json:"wiki_schluessel,omitempty"`
	WikiHatKey    bool              `json:"wiki_schluessel_da"`
	FristMonate   int               `json:"akte_frist_monate"`
	Felder        []string          `json:"felder_verfuegbar,omitempty"`
}

func (s *Server) handleLinksGet(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "anbindungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if role, err := adRole(ctx, tx, tenant); err != nil || role != "admin" {
			return 0, nil, &apiError{http.StatusForbidden, "Keine Berechtigung."}
		}
		v := linkView{DMSQuelle: "/openexclusa/protokolle", DMSFelder: map[string]string{}, DMSArten: []string{"eintritt", "wechsel", "austritt"},
			TicketArten: []string{}, TicketPrio: "normal", Felder: protokoll.DMSFelder, WikiSuche: "{einheit}", FristMonate: 12}
		var felder map[string]any
		err := tx.QueryRow(ctx, `SELECT dms_aktiv, dms_url, dms_repo, dms_quelle, dms_kategorie, dms_felder, dms_arten, dms_ca_pem,
				ticket_aktiv, ticket_url, ticket_arten, ticket_prioritaet, ticket_link, ticket_ca_pem, inventar_aktiv, inventar_url, inventar_ca_pem,
				wiki_aktiv, wiki_url, wiki_mandant, wiki_suche, wiki_ca_pem, akte_frist_monate
			FROM openexclusa.ad_anbindungen WHERE tenant_id = $1`, tenant).Scan(&v.DMSAktiv, &v.DMSURL, &v.DMSRepo, &v.DMSQuelle, &v.DMSKategorie,
			&felder, &v.DMSArten, &v.DMSCA, &v.TicketAktiv, &v.TicketURL, &v.TicketArten, &v.TicketPrio, &v.TicketLink, &v.TicketCA,
			&v.InvAktiv, &v.InvURL, &v.InvCA, &v.WikiAktiv, &v.WikiURL, &v.WikiMandant, &v.WikiSuche, &v.WikiCA, &v.FristMonate)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, err
		}
		for k, x := range felder {
			if s, ok := x.(string); ok {
				v.DMSFelder[k] = s
			}
		}
		if err == nil {
			if err := tx.QueryRow(ctx, `SELECT dms, ticket, inventar, wiki FROM openexclusa.ad_anbindung_schluessel_da($1)`, tenant).Scan(&v.DMSHatKey,
				&v.TicketHatKey, &v.InvHatKey, &v.WikiHatKey); err != nil &&
				!errors.Is(err, pgx.ErrNoRows) {
				return 0, nil, err
			}
		}
		return http.StatusOK, map[string]any{"anbindungen": v}, nil
	})
}

func adRole(ctx context.Context, tx pgx.Tx, tenant string) (string, error) {
	var role *string
	err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rolle($1)`, tenant).Scan(&role)
	if role == nil {
		return "", err
	}
	return *role, err
}

var dmsKey = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,100}$`)

// validateLinks prüft die Eingaben (dieselben Regeln wie die Datenbank,
// mit verständlicher Meldung).
func validateLinks(v *linkView) error {
	trim := func(p *string) { *p = strings.TrimSpace(*p) }
	for _, p := range []*string{&v.DMSURL, &v.DMSRepo, &v.DMSQuelle, &v.DMSKategorie, &v.TicketURL, &v.TicketLink, &v.TicketPrio,
		&v.InvURL, &v.WikiURL, &v.WikiMandant, &v.WikiSuche} {
		trim(p)
	}
	v.DMSURL, v.TicketURL = strings.TrimRight(v.DMSURL, "/"), strings.TrimRight(v.TicketURL, "/")
	v.InvURL, v.WikiURL = strings.TrimRight(v.InvURL, "/"), strings.TrimRight(v.WikiURL, "/")
	okURL := func(s string) bool {
		if s == "" {
			return true
		}
		u, err := url.Parse(s)
		return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(s) <= 300 &&
			!strings.ContainsAny(s, " \t\r\n")
	}
	if !okURL(v.DMSURL) || !okURL(v.TicketURL) || !okURL(v.InvURL) || !okURL(v.WikiURL) {
		return errors.New("Adressen bitte als https://name[:port][/pfad], ohne Anmeldedaten, Parameter oder Leerzeichen.")
	}
	if v.DMSRepo != "" && !regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`).MatchString(v.DMSRepo) {
		return errors.New("Repository-ID: nur Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich.")
	}
	if v.DMSQuelle == "" {
		v.DMSQuelle = "/openexclusa/protokolle"
	}
	if len(v.DMSQuelle) > 200 || strings.ContainsAny(v.DMSQuelle, " \t\r\n") || utf8.RuneCountInString(v.DMSKategorie) > 100 ||
		strings.ContainsFunc(v.DMSKategorie, isControl) {
		return errors.New("Quelle (ohne Leerzeichen, höchstens 200 Zeichen) und Kategorie (höchstens 100 Zeichen) prüfen.")
	}
	if v.DMSAktiv && (v.DMSURL == "" || v.DMSRepo == "" || v.DMSKategorie == "") {
		return errors.New("Für das DMS bitte Adresse, Repository-ID und Kategorie eintragen.")
	}
	if v.TicketAktiv && v.TicketURL == "" {
		return errors.New("Für das Ticketsystem bitte die Adresse eintragen.")
	}
	if v.InvAktiv && v.InvURL == "" || v.WikiAktiv && v.WikiURL == "" {
		return errors.New("Für OpenInventar und OpenChronik bitte jeweils die Adresse eintragen.")
	}
	if v.WikiMandant != "" && !regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`).MatchString(v.WikiMandant) {
		return errors.New("Mandant in OpenChronik: nur Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich.")
	}
	if v.WikiSuche == "" {
		v.WikiSuche = "{einheit}"
	}
	if utf8.RuneCountInString(v.WikiSuche) > 200 || strings.ContainsFunc(v.WikiSuche, isControl) {
		return errors.New("Suchtext für OpenChronik: höchstens 200 Zeichen.")
	}
	if v.FristMonate == 0 {
		v.FristMonate = 12
	}
	if v.FristMonate < 1 || v.FristMonate > 120 {
		return errors.New("Löschfrist: 1 bis 120 Monate.")
	}
	known := map[string]bool{}
	for _, f := range protokoll.DMSFelder {
		known[f] = true
	}
	for k, x := range v.DMSFelder {
		x = strings.TrimSpace(x)
		v.DMSFelder[k] = x
		if !known[k] || (x != "" && !dmsKey.MatchString(x)) {
			return errors.New("Feldzuordnung: Schlüssel der DMS-Eigenschaften nur aus Buchstaben, Ziffern, _ . : - (höchstens 100 Zeichen).")
		}
		if x == "" {
			delete(v.DMSFelder, k)
		}
	}
	arten := func(l []string) error {
		for _, a := range l {
			if a != "eintritt" && a != "wechsel" && a != "austritt" {
				return errors.New("Ungültige Vorgangsart.")
			}
		}
		return nil
	}
	if err := arten(v.DMSArten); err != nil {
		return err
	}
	if err := arten(v.TicketArten); err != nil {
		return err
	}
	if v.TicketPrio == "" {
		v.TicketPrio = "normal"
	}
	if v.TicketPrio != "low" && v.TicketPrio != "normal" && v.TicketPrio != "high" && v.TicketPrio != "urgent" {
		return errors.New("Ungültige Priorität.")
	}
	if v.TicketLink != "" && (!strings.HasPrefix(v.TicketLink, "https://") || !strings.Contains(v.TicketLink, "{nummer}") ||
		len(v.TicketLink) > 300 || strings.ContainsAny(v.TicketLink, " \t\r\n\"<>")) {
		return errors.New("Vorlage für Ticket-Verweise bitte als https://…{nummer}.")
	}
	for _, pem := range []*string{&v.DMSCA, &v.TicketCA, &v.InvCA, &v.WikiCA} {
		*pem = strings.TrimSpace(*pem)
		if len(*pem) > 20000 {
			return errors.New("Das Zertifikat der eigenen CA ist zu groß.")
		}
		if *pem != "" && !strings.Contains(*pem, "-----BEGIN CERTIFICATE-----") {
			return errors.New("Das Zertifikat der eigenen CA bitte als PEM (-----BEGIN CERTIFICATE-----).")
		}
	}
	if v.DMSSchluessel != nil && len(*v.DMSSchluessel) > 4000 || v.TicketKey != nil && len(*v.TicketKey) > 4000 ||
		v.InvKey != nil && len(*v.InvKey) > 4000 || v.WikiKey != nil && len(*v.WikiKey) > 4000 {
		return errors.New("API-Schlüssel zu lang.")
	}
	return nil
}

func (s *Server) handleLinksSave(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	var in linkView
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if in.DMSFelder == nil {
		in.DMSFelder = map[string]string{}
	}
	if in.DMSArten == nil {
		in.DMSArten = []string{}
	}
	if in.TicketArten == nil {
		in.TicketArten = []string{}
	}
	if err := validateLinks(&in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	seal := func(ziel, adresse string, key *string) ([]byte, error) {
		if key == nil {
			return nil, nil // unverändert
		}
		k := strings.TrimSpace(*key)
		if k == "" {
			return []byte{}, nil // entfernen
		}
		return auth.Seal(s.linkKey(), []byte(k), linkAAD(tenant, ziel, adresse))
	}
	dk, err := seal("dms", in.DMSURL, in.DMSSchluessel)
	if err != nil {
		internalError(w, "anbindungen", err)
		return
	}
	tk, err := seal("ticket", in.TicketURL, in.TicketKey)
	if err != nil {
		internalError(w, "anbindungen", err)
		return
	}
	ik, err := seal("inventar", in.InvURL, in.InvKey)
	if err != nil {
		internalError(w, "anbindungen", err)
		return
	}
	wk, err := seal("wiki", in.WikiURL, in.WikiKey)
	if err != nil {
		internalError(w, "anbindungen", err)
		return
	}
	daten := map[string]any{"dms_aktiv": in.DMSAktiv, "dms_url": in.DMSURL, "dms_repo": in.DMSRepo, "dms_quelle": in.DMSQuelle,
		"dms_kategorie": in.DMSKategorie, "dms_felder": in.DMSFelder, "dms_arten": in.DMSArten, "dms_ca_pem": in.DMSCA,
		"ticket_aktiv": in.TicketAktiv, "ticket_url": in.TicketURL, "ticket_arten": in.TicketArten, "ticket_prioritaet": in.TicketPrio,
		"ticket_link": in.TicketLink, "ticket_ca_pem": in.TicketCA, "inventar_aktiv": in.InvAktiv, "inventar_url": in.InvURL,
		"inventar_ca_pem": in.InvCA, "wiki_aktiv": in.WikiAktiv, "wiki_url": in.WikiURL, "wiki_mandant": in.WikiMandant,
		"wiki_suche": in.WikiSuche, "wiki_ca_pem": in.WikiCA, "akte_frist_monate": in.FristMonate}
	s.handle(w, r, "anbindungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_anbindung_speichern($1, $2, $3, $4, $5, $6)`, tenant, daten, dk, tk, ik, wk)
		return http.StatusOK, map[string]string{"zustand": "ok"}, err
	})
}

// handleLinksTest prüft DMS oder Ticketsystem mit den Werten aus dem
// Formular; ohne neuen Schlüssel gilt der gespeicherte (wenn die Adresse
// gleich geblieben ist).
func (s *Server) handleLinksTest(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	var in struct {
		linkView
		Ziel string `json:"ziel"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || (in.Ziel != "dms" && in.Ziel != "ticket" && in.Ziel != "inventar" && in.Ziel != "wiki") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	if in.DMSFelder == nil {
		in.DMSFelder = map[string]string{}
	}
	in.DMSAktiv, in.TicketAktiv, in.InvAktiv, in.WikiAktiv = false, false, false, false
	if err := validateLinks(&in.linkView); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	userID := sessionFrom(r.Context()).UserID
	var role string
	if err := s.withUser(r.Context(), userID, func(tx pgx.Tx) error {
		var err error
		role, err = adRole(r.Context(), tx, tenant)
		return err
	}); err != nil || role != "admin" {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	if !s.writes.allow("anbindung-pruefen:"+userID, 6, 60, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Prüfungen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	saved, err := s.loadLinks(r.Context(), tenant)
	if err != nil {
		internalError(w, "anbindungen", err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	dial := protokoll.Waehler(s.ldapDial(""))
	if in.Ziel == "dms" {
		key := ""
		if in.DMSSchluessel != nil && strings.TrimSpace(*in.DMSSchluessel) != "" {
			key = strings.TrimSpace(*in.DMSSchluessel)
		} else if saved.DMSURL == in.DMSURL {
			key = s.openLinkKey(tenant, "dms", saved.DMSURL, saved.DMSKey)
		}
		if in.DMSURL == "" {
			writeError(w, http.StatusBadRequest, "Bitte die Adresse des DMS eintragen.")
			return
		}
		d := protokoll.DMSApp{Ziel: protokoll.Ziel{URL: in.DMSURL, Schluessel: key, CAPEM: in.DMSCA, Waehler: dial}, Repo: in.DMSRepo}
		if err := d.Pruefen(ctx); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "meldung": i18n.Meldung(langOf(w), err.Error())})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "meldung": i18n.Meldung(langOf(w), "Verbindung zum DMS und API-Schlüssel in Ordnung.")})
		return
	}
	keyFor := func(ziel, url, savedURL string, typed *string, sealed []byte) string {
		if typed != nil && strings.TrimSpace(*typed) != "" {
			return strings.TrimSpace(*typed)
		}
		if savedURL == url {
			return s.openLinkKey(tenant, ziel, savedURL, sealed)
		}
		return ""
	}
	antwort := func(err error, ok, hinweis string) {
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "meldung": i18n.Meldung(langOf(w), err.Error())})
			return
		}
		m := i18n.Meldung(langOf(w), ok)
		if hinweis != "" {
			m += " " + i18n.Meldung(langOf(w), hinweis)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "meldung": m})
	}
	switch in.Ziel {
	case "ticket":
		if in.TicketURL == "" {
			writeError(w, http.StatusBadRequest, "Bitte die Adresse des Ticketsystems eintragen.")
			return
		}
		p := protokoll.Pforte{Ziel: protokoll.Ziel{URL: in.TicketURL, Schluessel: keyFor("ticket", in.TicketURL, saved.TicketURL, in.TicketKey, saved.TicketKey),
			CAPEM: in.TicketCA, Waehler: dial}}
		err := p.Pruefen(ctx)
		hinweis := ""
		if err == nil {
			if perr := p.PruefenPerson(ctx); perr != nil {
				hinweis = "Tickets zu einer Person darf der Schlüssel nicht lesen; die Personenakte zeigt dann keine Tickets."
			}
		}
		antwort(err, "Verbindung zum Ticketsystem und API-Schlüssel in Ordnung.", hinweis)
	case "inventar":
		if in.InvURL == "" {
			writeError(w, http.StatusBadRequest, "Bitte die Adresse von OpenInventar eintragen.")
			return
		}
		i := protokoll.Inventar{Ziel: protokoll.Ziel{URL: in.InvURL, Schluessel: keyFor("inventar", in.InvURL, saved.InvURL, in.InvKey, saved.InvKey),
			CAPEM: in.InvCA, Waehler: dial}}
		antwort(i.Pruefen(ctx), "Verbindung zu OpenInventar und API-Schlüssel in Ordnung.", "")
	case "wiki":
		if in.WikiURL == "" {
			writeError(w, http.StatusBadRequest, "Bitte die Adresse von OpenChronik eintragen.")
			return
		}
		c := protokoll.Chronik{Ziel: protokoll.Ziel{URL: in.WikiURL, Schluessel: keyFor("wiki", in.WikiURL, saved.WikiURL, in.WikiKey, saved.WikiKey),
			CAPEM: in.WikiCA, Waehler: dial}, Mandant: in.WikiMandant}
		antwort(c.Pruefen(ctx), "Verbindung zu OpenChronik und API-Schlüssel in Ordnung.", "")
	}
}
