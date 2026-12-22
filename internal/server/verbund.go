// SPDX-License-Identifier: AGPL-3.0-only

package server

// Verbund: Verbindungen zu anderen Programmen, ohne dass jemand eine Adresse
// oder einen Schlüssel abtippt (docs/verbund.md, Migration mit „verbund“ im Namen).
//
// Ein Antrag kommt über den Befehl „verbund“ auf dem Server oder als Datei über
// diese angemeldete Oberfläche herein, nie über einen offenen Endpunkt. Er ist
// dann nur ein Vorschlag. Ein Admin wählt den Mandanten, bestätigt mit frischem
// Code, und erst dabei entsteht der Schlüssel. Welche Rechte er hat, steht je
// Art fest im Code (verbund_arten.go); ein Antrag kann nichts anderes verlangen.
//
// Diese Datei ist in den Programmen der Familie bis auf Namen gleich; was nur
// dieses Programm betrifft, steht in verbund_arten.go.

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/verbund"
)

const (
	verbundAnbieter      = "anbieter"
	verbundAntragsteller = "antragsteller"
)

// verbundExtra ist ein Recht, das der Admin einzeln bestätigt (Schreiben,
// Abfragen von Personen).
type verbundExtra struct {
	Name    string `json:"name"`
	Pflicht bool   `json:"pflicht"` // ohne dieses Recht hat die Art keinen Sinn
}

// verbundArt beschreibt eine Verbindung aus der Sicht dieses Programms.
type verbundArt struct {
	Art     string         `json:"art"`
	Rolle   string         `json:"rolle"`
	Partner []string       `json:"partner"` // „*“ beim Anbieter: jedes Programm, das genau diese Art stellt
	Extras  []verbundExtra `json:"zusatz"`
	// EinsVon: mindestens eines der Extras muss gewählt sein.
	EinsVon bool `json:"eins_von"`
	// Braucht: Angaben, die der Admin beim Bestätigen macht (team, absender),
	// und bei welchem Extra; leer = immer.
	Braucht map[string]string `json:"braucht"`
	// Netz: dieses Programm ruft das andere auf, die Adresse muss in der
	// Netzfreigabe stehen.
	Netz bool `json:"netz"`

	// Anbieter: Schlüssel ausstellen (in der Transaktion der Bestätigung) und
	// beim Trennen zurücknehmen.
	ausstellen func(ctx context.Context, s *Server, tx pgx.Tx, z *verbundZeile, tenant string, w verbundWahl) (verbund.Secret, *string, error)
	// Antragsteller: aus der geöffneten Antwort die Verbindung herstellen
	// (Dienst) und prüfen.
	herstellen func(ctx context.Context, s *Server, id, tenant, url string, g *verbund.Secret) error
	pruefen    func(ctx context.Context, s *Server, id, tenant string) error
	// Antragsteller, statt herstellen: mit den Rechten der bestätigenden Person
	// einrichten. Für Vorschläge, deren Inhalt sie vorher sieht (Angebot).
	einrichten func(ctx context.Context, s *Server, user string, z *verbundZeile, tenant string, g *verbund.Secret) error
	// ziel: Adresse, die dieses Programm danach aufruft, falls es nicht die des
	// anderen Programms ist.
	ziel func(g *verbund.Secret) string
	// Beide: beim Trennen zurücknehmen (in der Transaktion der Person).
	zuruecknehmen func(ctx context.Context, tx pgx.Tx, z *verbundZeile) error
}

// verbundWahl ist, was der Admin zu einem Antrag bestätigt.
type verbundWahl struct {
	ID      string            `json:"id"`
	Mandant string            `json:"mandant"`
	Zusatz  []string          `json:"zusatz"`
	Angaben map[string]string `json:"angaben"`
	// Netz: Adresse des anderen Programms in die Netzfreigabe aufnehmen (nur Betreiber).
	Netz bool `json:"netz"`
}

// verbundZeile ist ein Eintrag, wie ihn die Oberfläche sieht.
type verbundZeile struct {
	ID       string    `json:"id"`
	Rolle    string    `json:"rolle"`
	Art      string    `json:"art"`
	Produkt  string    `json:"produkt"`
	Name     *string   `json:"name"`
	Adresse  *string   `json:"adresse"`
	CA       *string   `json:"-"`
	Antrag   string    `json:"-"`
	Antwort  bool      `json:"antwort"`
	Zustand  string    `json:"zustand"`
	Mandant  *string   `json:"mandant"`
	Frei     bool      `json:"freigegeben"`
	Zusatz   []string  `json:"gewaehlt"`
	Ref      *string   `json:"-"`
	Quelle   string    `json:"quelle"`
	Erstellt time.Time `json:"erstellt"`
	Ablauf   time.Time `json:"ablauf"`
	// Kennzeichen zum Vergleichen mit dem anderen Programm.
	Kennzeichen string `json:"kennzeichen"`
	NetzFehlt   bool   `json:"netz_fehlt"`
	// Was der Vorschlag enthält, ohne Geheimnis; nur solange er offen ist.
	Angebot map[string]string `json:"angebot,omitempty"`
	Ziel    string            `json:"ziel,omitempty"`
}

const verbundSpalten = `id, role, kind, product, name, url, ca_pem, request, answer IS NOT NULL,
	CASE WHEN state IN ('vorschlag', 'bestaetigt') AND expires_at <= now() THEN 'abgelaufen' ELSE state END,
	tenant_id::text, released, extras, ref::text, source, created_at, expires_at`

func scanVerbund(r pgx.CollectableRow) (*verbundZeile, error) {
	var z verbundZeile
	if err := r.Scan(&z.ID, &z.Rolle, &z.Art, &z.Produkt, &z.Name, &z.Adresse, &z.CA, &z.Antrag, &z.Antwort, &z.Zustand,
		&z.Mandant, &z.Frei, &z.Zusatz, &z.Ref, &z.Quelle, &z.Erstellt, &z.Ablauf); err != nil {
		return nil, err
	}
	// Zum Zeitpunkt des Anlegens gelesen: Das Kennzeichen bleibt auch nach dem Ablauf.
	if r, err := verbund.ParseRequest([]byte(z.Antrag), z.Ablauf.Add(-time.Second)); err == nil {
		z.Kennzeichen = r.Mark()
	}
	return &z, nil
}

func (s *Server) verbundLesen(ctx context.Context, tx pgx.Tx, id string) (*verbundZeile, error) {
	rows, err := tx.Query(ctx, `SELECT `+verbundSpalten+` FROM openexclusa.verbund WHERE id = $1`, id)
	if err != nil {
		return nil, err
	}
	z, err := pgx.CollectExactlyOneRow(rows, scanVerbund)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	return z, err
}

// verbundInhalt liest bei Vorschlägen, die der Admin sehen soll, die Angaben.
func (s *Server) verbundInhalt(ctx context.Context, z *verbundZeile, art *verbundArt) (*verbund.Secret, error) {
	if art.einrichten == nil || !z.Antwort || z.Zustand != "vorschlag" && z.Zustand != "bestaetigt" {
		return nil, nil
	}
	o, err := s.verbundOeffnen(ctx, z.ID)
	if err != nil || o.antwort == nil {
		return nil, err
	}
	a, err := verbund.ParseAnswer([]byte(*o.antwort))
	if err != nil {
		return nil, verbundFehler(err)
	}
	g, err := s.verbundGeheim(z.ID, o, a)
	if err != nil {
		return nil, err
	}
	z.Angebot = map[string]string{}
	for k, v := range g.Data {
		if k == "wurzel" {
			v = verbundWurzelText(v)
		}
		z.Angebot[k] = v
	}
	if art.ziel != nil {
		z.Ziel = art.ziel(g)
	}
	return g, nil
}

// verbundWurzelText: eine Wurzel (base64) so, dass man sie vergleichen kann.
func verbundWurzelText(b string) string {
	der, err := base64.StdEncoding.DecodeString(b)
	if err != nil {
		return "–"
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return "–"
	}
	return fmt.Sprintf("%s, SHA-256 %x", c.Subject.CommonName, sha256.Sum256(der))
}

// netzAdresse: das Ziel für die Netzfreigabe.
func (z *verbundZeile) netzAdresse() string {
	if z.Ziel != "" {
		return z.Ziel
	}
	return *z.Adresse
}

func verbundArtZu(rolle, art, partner string) (*verbundArt, bool) {
	for i := range verbundArten {
		a := &verbundArten[i]
		if a.Rolle == rolle && a.Art == art && (slices.Contains(a.Partner, partner) ||
			rolle == verbundAnbieter && partner != "einrichter" && slices.Contains(a.Partner, "*")) {
			return a, true
		}
	}
	return nil, false
}

func verbundFehler(err error) error {
	for _, e := range []error{verbund.ErrFormat, verbund.ErrVersion, verbund.ErrExpired, verbund.ErrFuture, verbund.ErrMatch} {
		if errors.Is(err, e) {
			return badRequest(e.Error() + ".")
		}
	}
	return err
}

func verbundAAD(id string) []byte { return []byte("verbund antrag|" + id) }

// verbundSelbst: dieses Programm mit Adresse und eigener Wurzel.
func (s *Server) verbundSelbst() verbund.Party {
	p := verbund.Party{Product: verbundProdukt, Name: verbundTitel, URL: strings.TrimRight(s.cfg.BaseURL.String(), "/")}
	p.Root = s.verbundWurzel()
	return p
}

// --- Annehmen, Stellen, Zustellen (Befehl und Oberfläche) ---------------------

// verbundAnlegen speichert einen Antrag. tx nil: über den Befehl, ohne Mandant.
type verbundSpeichern func(ctx context.Context, rolle string, r *verbund.Request, partner verbund.Party, private []byte) error

func (s *Server) verbundPerBefehl(ctx context.Context, rolle string, r *verbund.Request, p verbund.Party, private []byte) error {
	_, err := s.verbundDienst().Exec(ctx, `SELECT openexclusa.verbund_dienst_add($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		r.ID, rolle, r.Kind, p.Product, nullStr(p.Name), nullStr(p.URL), p.Root, string(r.Bytes()), private, r.Expires)
	return err
}

func verbundPerPerson(tx pgx.Tx, tenant string) verbundSpeichern {
	return func(ctx context.Context, rolle string, r *verbund.Request, p verbund.Party, private []byte) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.verbund_add($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			r.ID, rolle, r.Kind, p.Product, nullStr(p.Name), nullStr(p.URL), p.Root, string(r.Bytes()), private, r.Expires, tenant)
		return err
	}
}

func nullStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// verbundStellen: dieses Programm stellt einen Antrag an partner. Ist dessen
// Adresse schon bekannt (Karte), muss die Antwort von genau dort kommen.
func (s *Server) verbundStellen(ctx context.Context, art string, partner verbund.Party, speichern verbundSpeichern) (*verbund.Request, error) {
	if _, ok := verbundArtZu(verbundAntragsteller, art, partner.Product); !ok {
		return nil, badRequest("Diese Verbindung gibt es hier nicht.")
	}
	r, private, err := verbund.NewRequest(art, partner.Product, s.verbundSelbst(), s.now())
	if err != nil {
		return nil, verbundFehler(err)
	}
	box, err := auth.Seal(s.boxKey, private, verbundAAD(r.ID))
	if err != nil {
		return nil, err
	}
	return r, speichern(ctx, verbundAntragsteller, r, partner, box)
}

// verbundAnnehmen: ein anderes Programm möchte etwas von diesem.
func (s *Server) verbundAnnehmen(ctx context.Context, datei []byte, speichern verbundSpeichern) (*verbund.Request, error) {
	r, err := verbund.ParseRequest(datei, s.now())
	if err != nil {
		return nil, verbundFehler(err)
	}
	if r.To != verbundProdukt {
		return nil, badRequest("Dieser Antrag richtet sich an ein anderes Programm.")
	}
	if _, ok := verbundArtZu(verbundAnbieter, r.Kind, r.From.Product); !ok {
		return nil, badRequest("Diese Verbindung bietet dieses Programm nicht an.")
	}
	return r, speichern(ctx, verbundAnbieter, r, r.From, nil)
}

type verbundOffen struct {
	rolle, art, produkt, zustand string
	url, ca, antwort             *string
	antrag                       string
	privat                       []byte
	tenant                       *string
	abgelaufen                   bool
}

func (s *Server) verbundOeffnen(ctx context.Context, id string) (*verbundOffen, error) {
	var o verbundOffen
	err := s.verbundDienst().QueryRow(ctx, `SELECT role, kind, product, url, ca_pem, request, private_enc, answer, state, tenant_id::text, expired
		FROM openexclusa.verbund_dienst_open($1)`, id).
		Scan(&o.rolle, &o.art, &o.produkt, &o.url, &o.ca, &o.antrag, &o.privat, &o.antwort, &o.zustand, &o.tenant, &o.abgelaufen)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	return &o, err
}

// verbundGeheim öffnet eine Antwort mit dem privaten Schlüssel des Antrags.
func (s *Server) verbundGeheim(id string, o *verbundOffen, a *verbund.Answer) (*verbund.Secret, error) {
	if o.rolle != verbundAntragsteller || o.privat == nil {
		return nil, badRequest("Diese Antwort wurde schon benutzt oder gehört zu keinem Antrag von hier.")
	}
	r, err := verbund.ParseRequest([]byte(o.antrag), s.now())
	if err != nil {
		return nil, verbundFehler(err)
	}
	private, err := auth.Open(s.boxKey, o.privat, verbundAAD(id))
	if err != nil {
		return nil, errors.New("Schlüssel des Antrags nicht lesbar (Hauptschlüssel gewechselt?)")
	}
	g, err := r.Open(private, a, s.now())
	return g, verbundFehler(err)
}

// verbundZustellen prüft eine Antwort vollständig, bevor ablegen sie speichert.
// Ist der Antrag schon bestätigt, steht die Verbindung danach.
func (s *Server) verbundZustellen(ctx context.Context, datei []byte, ablegen func(a *verbund.Answer) error) (string, error) {
	a, err := verbund.ParseAnswer(datei)
	if err != nil {
		return "", verbundFehler(err)
	}
	o, err := s.verbundOeffnen(ctx, a.ID)
	if errors.Is(err, errNotFound) {
		return "", badRequest("Diese Antwort wurde schon benutzt oder gehört zu keinem Antrag von hier.")
	}
	if err != nil {
		return "", err
	}
	if _, err := s.verbundGeheim(a.ID, o, a); err != nil {
		return "", err
	}
	if err := ablegen(a); err != nil {
		return "", err
	}
	if o.zustand == "bestaetigt" {
		return a.ID, s.verbundHerstellen(ctx, a.ID)
	}
	return a.ID, nil
}

// verbundHerstellen: bestätigt und beantwortet, also verbinden. Alles Nötige
// prüft die Datenbank noch einmal in einem Schritt (verbund_take).
func (s *Server) verbundHerstellen(ctx context.Context, id string) error {
	o, err := s.verbundOeffnen(ctx, id)
	if err != nil {
		return err
	}
	if o.zustand != "bestaetigt" || o.antwort == nil || o.tenant == nil || o.url == nil {
		return badRequest("Diese Verbindung ist noch nicht bestätigt oder die Antwort fehlt.")
	}
	art, ok := verbundArtZu(verbundAntragsteller, o.art, o.produkt)
	if !ok || art.herstellen == nil {
		return badRequest("Diese Verbindung gibt es hier nicht.")
	}
	a, err := verbund.ParseAnswer([]byte(*o.antwort))
	if err != nil {
		return verbundFehler(err)
	}
	g, err := s.verbundGeheim(id, o, a)
	if err != nil {
		return err
	}
	return art.herstellen(ctx, s, id, *o.tenant, *o.url, g)
}

// verbundEinrichten: ein Vorschlag des Einrichters, gerade bestätigt. Gelingt er
// nicht, ist er wieder offen, damit die Person es nach der Korrektur noch einmal
// versuchen kann.
func (s *Server) verbundEinrichten(ctx context.Context, user string, z *verbundZeile, art *verbundArt, tenant string) error {
	z.Zustand = "bestaetigt"
	g, err := s.verbundInhalt(ctx, z, art)
	if err == nil && g == nil {
		err = badRequest("Diese Verbindung ist noch nicht bestätigt oder die Antwort fehlt.")
	}
	if err == nil {
		err = art.einrichten(ctx, s, user, z, tenant, g)
	}
	if err != nil {
		if e := s.withUser(context.WithoutCancel(ctx), user, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.WithoutCancel(ctx), `SELECT openexclusa.verbund_reopen($1)`, z.ID)
			return err
		}); e != nil {
			slog.Error("Verbund: Vorschlag nicht wieder geöffnet", "fehler", e)
		}
	}
	return err
}

// verbundUmschalter: Menü mit den anderen Programmen in der Kopfleiste. Nur
// Namen und Adressen; kein Schlüssel, keine Abfrage.
var verbundUmschalter = verbundArt{Art: "umschalter", Rolle: verbundAntragsteller, Partner: []string{"einrichter"}, Extras: []verbundExtra{},
	Braucht: map[string]string{},
	einrichten: func(ctx context.Context, s *Server, user string, z *verbundZeile, _ string, g *verbund.Secret) error {
		l, err := verbundVerweise(g)
		if err != nil {
			return err
		}
		return s.withUser(ctx, user, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT openexclusa.verbund_finish($1, NULL, $2)`, z.ID, map[string]any{"verweise": l})
			return err
		})
	}}

type verbundVerweis struct {
	Name    string `json:"name"`
	Adresse string `json:"adresse"`
}

// verbundVerweise: je Programm eine Angabe „Name https://adresse“.
func verbundVerweise(g *verbund.Secret) ([]verbundVerweis, error) {
	l := []verbundVerweis{}
	for _, k := range slices.Sorted(maps.Keys(g.Data)) {
		i := strings.LastIndexByte(g.Data[k], ' ')
		if i < 1 || g.Value != "" {
			return nil, verbundFehler(verbund.ErrFormat)
		}
		v := verbundVerweis{Name: g.Data[k][:i], Adresse: g.Data[k][i+1:]}
		if err := (verbund.Party{Product: k, Name: v.Name, URL: v.Adresse}).Check(); err != nil {
			return nil, verbundFehler(verbund.ErrFormat)
		}
		if k != verbundProdukt {
			l = append(l, v)
		}
	}
	if len(l) == 0 {
		return nil, badRequest("Der Vorschlag nennt keine anderen Programme.")
	}
	return l, nil
}

// handleVerbundVerweise: der Umschalter für die angemeldete Person. Er gilt für
// den Mandanten, für den er bestätigt wurde, und alles darunter.
func (s *Server) handleVerbundVerweise(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "verbund", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var l json.RawMessage
		if err := tx.QueryRow(ctx, `SELECT openexclusa.verbund_links()`).Scan(&l); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"verweise": l}, nil
	})
}

// --- Oberfläche -----------------------------------------------------------------

func (s *Server) handleVerbundList(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "verbund", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var admin, root, betreiber bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM openexclusa.admin_tenants()), openexclusa.is_root_admin(),
			openexclusa.is_platform_operator()`).Scan(&admin, &root, &betreiber); err != nil {
			return 0, nil, err
		}
		if !admin && !betreiber {
			return 0, nil, errNotFound
		}
		rows, err := tx.Query(ctx, `SELECT `+verbundSpalten+` FROM openexclusa.verbund ORDER BY created_at DESC, id LIMIT 200`)
		if err != nil {
			return 0, nil, err
		}
		list, err := pgx.CollectRows(rows, scanVerbund)
		if err != nil {
			return 0, nil, err
		}
		for _, z := range list {
			art, ok := verbundArtZu(z.Rolle, z.Art, z.Produkt)
			if !ok {
				continue
			}
			// Ein unlesbarer Vorschlag bleibt sichtbar, damit man ihn ablehnen kann.
			if _, err := s.verbundInhalt(ctx, z, art); err != nil {
				slog.Warn("Verbund: Vorschlag nicht lesbar", "id", z.ID, "fehler", err)
			}
			if art.Netz && z.Adresse != nil {
				z.NetzFehlt = !s.verbundNetzFrei(ctx, z)
			}
		}
		if list == nil {
			list = []*verbundZeile{}
		}
		type mandant struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Eigen bool   `json:"eigen"`
		}
		rows, err = tx.Query(ctx, `SELECT id::text, name, own FROM openexclusa.verbund_tenants()`)
		if err != nil {
			return 0, nil, err
		}
		mandanten, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (mandant, error) {
			var m mandant
			return m, r.Scan(&m.ID, &m.Name, &m.Eigen)
		})
		if err != nil {
			return 0, nil, err
		}
		ich := s.verbundSelbst()
		return http.StatusOK, map[string]any{"adresse": ich.URL, "hauptadmin": root, "betreiber": betreiber, "arten": verbundArten,
			"eintraege": list, "mandanten": mandanten}, nil
	})
}

func verbundID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if len(id) != 22 || strings.ContainsFunc(id, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_')
	}) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return "", false
	}
	return id, true
}

// handleVerbundAntrag stellt einen Antrag und liefert ihn als Datei. Sie enthält
// nichts Geheimes; ohne Bestätigung in beiden Programmen bewirkt sie nichts.
func (s *Server) handleVerbundAntrag(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mandant string `json:"mandant"`
		Art     string `json:"art"`
		Partner string `json:"partner"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(in.Mandant) {
		writeError(w, http.StatusBadRequest, "Mandant fehlt.")
		return
	}
	s.handle(w, r, "verbund", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := s.verbundAdmin(ctx, tx, in.Mandant); err != nil {
			return 0, nil, err
		}
		q, err := s.verbundStellen(ctx, in.Art, verbund.Party{Product: in.Partner}, verbundPerPerson(tx, in.Mandant))
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, map[string]any{"id": q.ID, "kennzeichen": q.Mark(), "datei": string(q.Bytes())}, nil
	})
}

// handleVerbundDatei nimmt einen Antrag oder eine Antwort als Datei an.
func (s *Server) handleVerbundDatei(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mandant string `json:"mandant"`
		Datei   string `json:"datei"`
	}
	if !readJSONMax(w, r, &in, 2*verbund.MaxSize) {
		return
	}
	if !uuidPattern.MatchString(in.Mandant) {
		writeError(w, http.StatusBadRequest, "Mandant fehlt.")
		return
	}
	user := sessionFrom(r.Context()).UserID
	if err := s.withUser(r.Context(), user, func(tx pgx.Tx) error { return s.verbundAdmin(r.Context(), tx, in.Mandant) }); err != nil {
		writeDBError(w, "verbund", err)
		return
	}
	switch verbund.TypeOf([]byte(in.Datei)) {
	case "antrag":
		s.handle(w, r, "verbund", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
			q, err := s.verbundAnnehmen(ctx, []byte(in.Datei), verbundPerPerson(tx, in.Mandant))
			if err != nil {
				return 0, nil, err
			}
			return http.StatusCreated, map[string]any{"id": q.ID, "typ": "antrag"}, nil
		})
	case "antwort":
		id, err := s.verbundZustellen(r.Context(), []byte(in.Datei), func(a *verbund.Answer) error {
			return s.withUser(r.Context(), user, func(tx pgx.Tx) error {
				_, err := tx.Exec(r.Context(), `SELECT openexclusa.verbund_answer($1, $2, $3, $4, $5, $6)`,
					a.ID, in.Datei, a.From.Product, a.From.Name, a.From.URL, a.From.Root)
				return err
			})
		})
		if err != nil {
			writeDBError(w, "verbund", err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "typ": "antwort"})
	default:
		writeDBError(w, "verbund", verbundFehler(verbund.ErrFormat))
	}
}

// handleVerbundDateiHolen: Antwort (Anbieter) oder Antrag (Antragsteller) zum
// Mitnehmen. Das Geheimnis in der Antwort liest nur der Antragsteller.
func (s *Server) handleVerbundDateiHolen(w http.ResponseWriter, r *http.Request) {
	id, ok := verbundID(w, r)
	if !ok {
		return
	}
	s.handle(w, r, "verbund", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		z, err := s.verbundLesen(ctx, tx, id)
		if err != nil {
			return 0, nil, err
		}
		datei := z.Antrag
		if z.Rolle == verbundAnbieter {
			if z.Zustand != "verbunden" || !s.now().Before(z.Ablauf) {
				return 0, nil, badRequest("Für diesen Antrag liegt keine gültige Antwort bereit.")
			}
			if err := tx.QueryRow(ctx, `SELECT answer FROM openexclusa.verbund WHERE id = $1`, id).Scan(&datei); err != nil {
				return 0, nil, err
			}
		} else if z.Zustand != "vorschlag" && z.Zustand != "bestaetigt" {
			return 0, nil, badRequest("Dieser Antrag ist erledigt oder abgelaufen.")
		}
		return http.StatusOK, map[string]any{"datei": datei}, nil
	})
}

// verbundPruefeWahl prüft die Angaben des Admins gegen die Art.
func verbundPruefeWahl(art *verbundArt, w *verbundWahl) error {
	if !uuidPattern.MatchString(w.Mandant) {
		return badRequest("Bitte zu jeder gewählten Verbindung einen Mandanten wählen.")
	}
	gewaehlt := map[string]bool{}
	for _, x := range w.Zusatz {
		if gewaehlt[x] || !slices.ContainsFunc(art.Extras, func(e verbundExtra) bool { return e.Name == x }) {
			return badRequest("Unbekanntes Recht.")
		}
		gewaehlt[x] = true
	}
	for _, e := range art.Extras {
		if e.Pflicht && !gewaehlt[e.Name] {
			return badRequest("Diese Verbindung braucht ein Recht, das einzeln zu bestätigen ist.")
		}
	}
	if art.EinsVon && len(gewaehlt) == 0 {
		return badRequest("Bitte mindestens ein Recht bestätigen.")
	}
	for k, bei := range art.Braucht {
		if (bei == "" || gewaehlt[bei]) && strings.TrimSpace(w.Angaben[k]) == "" {
			return badRequest("Bitte alle Angaben zur Verbindung ausfüllen.")
		}
	}
	for k := range w.Angaben {
		if _, ok := art.Braucht[k]; !ok {
			return badRequest("Unbekannte Angabe.")
		}
	}
	return nil
}

// handleVerbundBestaetigen: alle gewählten Vorschläge mit einem frischen Code.
// Alles oder nichts: Scheitert einer, entsteht kein Schlüssel.
func (s *Server) handleVerbundBestaetigen(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Eintraege []verbundWahl `json:"eintraege"`
		Code      string        `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Eintraege) == 0 || len(in.Eintraege) > 50 {
		writeError(w, http.StatusBadRequest, "Bitte mindestens eine Verbindung wählen.")
		return
	}
	user := sessionFrom(r.Context()).UserID
	// Vor dem Code: gibt es alles, und darf die Person es sehen?
	zeilen := make([]*verbundZeile, len(in.Eintraege))
	arten := make([]*verbundArt, len(in.Eintraege))
	err := s.withUser(r.Context(), user, func(tx pgx.Tx) error {
		seen := map[string]bool{}
		for i := range in.Eintraege {
			e := &in.Eintraege[i]
			z, err := s.verbundLesen(r.Context(), tx, e.ID)
			if err != nil {
				return err
			}
			art, ok := verbundArtZu(z.Rolle, z.Art, z.Produkt)
			if !ok || seen[e.ID] {
				return badRequest("Diese Verbindung gibt es hier nicht.")
			}
			seen[e.ID] = true
			if err := verbundPruefeWahl(art, e); err != nil {
				return err
			}
			if err := s.verbundAdmin(r.Context(), tx, e.Mandant); err != nil {
				return err
			}
			if e.Netz && (!art.Netz || z.Adresse == nil) {
				return badRequest("Diese Verbindung braucht keine Netzfreigabe.")
			}
			if _, err := s.verbundInhalt(r.Context(), z, art); err != nil {
				return err
			}
			zeilen[i], arten[i] = z, art
		}
		return nil
	})
	if err == nil {
		err = s.confirmCode(r, in.Code)
	}
	if err != nil {
		writeDBError(w, "verbund", err)
		return
	}
	err = s.withUser(r.Context(), user, func(tx pgx.Tx) error {
		ctx := r.Context()
		for i, e := range in.Eintraege {
			z, art := zeilen[i], arten[i]
			zusatz := e.Zusatz
			if zusatz == nil {
				zusatz = []string{}
			}
			angaben := e.Angaben
			if angaben == nil {
				angaben = map[string]string{}
			}
			if _, err := tx.Exec(ctx, `SELECT openexclusa.verbund_decide($1, $2, $3, $4)`, e.ID, e.Mandant, zusatz, angaben); err != nil {
				return err
			}
			if e.Netz && !s.verbundNetzFrei(ctx, z) {
				if err := s.verbundNetzAufnehmen(ctx, tx, z); err != nil {
					return err
				}
			}
			if z.Rolle != verbundAnbieter {
				continue
			}
			q, err := verbund.ParseRequest([]byte(z.Antrag), s.now())
			if err != nil {
				return verbundFehler(err)
			}
			g, ref, err := art.ausstellen(ctx, s, tx, z, e.Mandant, e)
			if err != nil {
				return err
			}
			antwort, err := q.Seal(s.verbundSelbst(), g)
			if err != nil {
				return verbundFehler(err)
			}
			if _, err := tx.Exec(ctx, `SELECT openexclusa.verbund_issued($1, $2, $3)`, e.ID, string(antwort), ref); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		writeDBError(w, "verbund", err)
		return
	}
	s.verbundNetzNachher(r.Context())
	// Anträge, deren Antwort schon da ist, gleich verbinden. Was hier scheitert,
	// bleibt bestätigt und nennt den Grund.
	fehler := map[string]string{}
	for i, z := range zeilen {
		if z.Rolle == verbundAntragsteller && z.Antwort {
			err := error(nil)
			if arten[i].einrichten != nil {
				err = s.verbundEinrichten(r.Context(), user, z, arten[i], in.Eintraege[i].Mandant)
			} else {
				err = s.verbundHerstellen(r.Context(), z.ID)
			}
			if err != nil {
				fehler[z.ID] = verbundMeldung(err)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"fehler": fehler})
}

func verbundName(z *verbundZeile) string {
	if z.Name != nil {
		return *z.Name
	}
	return z.Produkt
}

// verbundMeldung: Fehler für Menschen, ohne Einzelheiten der Datenbank.
func verbundMeldung(err error) string {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.msg
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if pe.Code == "23514" && pe.ConstraintName == "" {
			return pe.Message
		}
		return "Interner Fehler."
	}
	return err.Error()
}

func (s *Server) handleVerbundAblehnen(w http.ResponseWriter, r *http.Request) {
	id, ok := verbundID(w, r)
	if !ok {
		return
	}
	s.handle(w, r, "verbund", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		_, err := tx.Exec(ctx, `SELECT openexclusa.verbund_reject($1)`, id)
		return http.StatusNoContent, nil, err
	})
}

// handleVerbundFreigeben: Der Betreiber ordnet einen Vorschlag einem Mandanten
// zu; erst dann kann dessen Admin bestätigen.
func (s *Server) handleVerbundFreigeben(w http.ResponseWriter, r *http.Request) {
	id, ok := verbundID(w, r)
	if !ok {
		return
	}
	var in struct {
		Mandant string `json:"mandant"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(in.Mandant) {
		writeError(w, http.StatusBadRequest, "Mandant fehlt.")
		return
	}
	s.handle(w, r, "verbund", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		_, err := tx.Exec(ctx, `SELECT openexclusa.verbund_release($1, $2)`, id, in.Mandant)
		return http.StatusNoContent, nil, err
	})
}

func (s *Server) handleVerbundTrennen(w http.ResponseWriter, r *http.Request) {
	id, ok := verbundID(w, r)
	if !ok {
		return
	}
	s.handle(w, r, "verbund", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		z, err := s.verbundLesen(ctx, tx, id)
		if err != nil {
			return 0, nil, err
		}
		if _, err := tx.Exec(ctx, `SELECT openexclusa.verbund_disconnect($1)`, id); err != nil {
			return 0, nil, err
		}
		if art, ok := verbundArtZu(z.Rolle, z.Art, z.Produkt); ok && art.zuruecknehmen != nil {
			if err := art.zuruecknehmen(ctx, tx, z); err != nil {
				return 0, nil, err
			}
		}
		return http.StatusNoContent, nil, nil
	})
}

func (s *Server) handleVerbundPruefen(w http.ResponseWriter, r *http.Request) {
	id, ok := verbundID(w, r)
	if !ok {
		return
	}
	var z *verbundZeile
	err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) (err error) {
		if z, err = s.verbundLesen(r.Context(), tx, id); err != nil {
			return err
		}
		if z.Mandant == nil {
			return badRequest("Diese Verbindung steht nicht.")
		}
		return s.verbundAdmin(r.Context(), tx, *z.Mandant)
	})
	if err == nil {
		err = s.verbundPruefen(r.Context(), id, z.Rolle, z.Art, z.Produkt, z.Zustand, *z.Mandant)
	}
	var ae *apiError
	if errors.As(err, &ae) || errors.Is(err, errNotFound) {
		writeDBError(w, "verbund", err)
		return
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "fehler": verbundMeldung(err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// verbundPruefen: Der Antragsteller fragt an, der Anbieter kann nichts prüfen.
func (s *Server) verbundPruefen(ctx context.Context, id, rolle, art, produkt, zustand, tenant string) error {
	if zustand != "verbunden" {
		return badRequest("Diese Verbindung steht nicht.")
	}
	a, ok := verbundArtZu(rolle, art, produkt)
	if !ok || rolle != verbundAntragsteller {
		return badRequest("Prüfen kann nur das Programm, das den Antrag gestellt hat.")
	}
	if a.pruefen == nil {
		return nil // nur Verweise, nichts abzufragen
	}
	return a.pruefen(ctx, s, id, tenant)
}

// verbundZiel: Host aus einer Adresse, wie ihn die Netzfreigabe kennt.
func verbundZiel(adresse string) (art, wert string, ok bool) {
	u, err := url.Parse(adresse)
	if err != nil || u.Hostname() == "" {
		return "", "", false
	}
	h := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(h); err == nil {
		return "netz", netip.PrefixFrom(a, a.BitLen()).String(), true
	}
	return "host", h, true
}

// verbundUnter: Liegt ziel unter der Adresse des bestätigten Programms?
func verbundUnter(adresse, ziel string) bool {
	return strings.HasPrefix(ziel, strings.TrimRight(adresse, "/")+"/") && !strings.Contains(ziel, "..")
}
