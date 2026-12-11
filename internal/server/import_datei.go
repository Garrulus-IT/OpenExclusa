// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Lesen einer Datei mit Eintrittsmeldungen (CSV). Reine Funktionen ohne
// Datenbank: Was hier herauskommt, sind Zeilen aus Text; geprüft wird jede
// Zeile danach genauso wie eine Eingabe in der Maske (validateNotice).

// Grenzen einer Datei. Wer sie überschreitet, bekommt eine Meldung, und
// nichts wird angelegt.
const (
	importMaxBytes   = 1 << 20
	importMaxRows    = 500
	importMaxColumns = 40
	importMaxCell    = 500
)

// importTable ist die gelesene Datei.
type importTable struct {
	Delimiter string     // ";", "," oder "\t"
	Charset   string     // "utf-8" oder "windows-1252"
	Header    []string   // Überschriften (leer, wenn die Datei keine hat)
	Rows      [][]string // Datenzeilen
	Lines     []int      // Zeilennummer in der Datei je Datenzeile (ab 1)
	Columns   int
}

// windows1252 bildet die Bytes 0x80–0x9F ab; 0 heißt: in Windows-1252 nicht
// belegt. Alle anderen Bytes entsprechen dem gleichnamigen Unicode-Zeichen.
var windows1252 = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
}

func decodeWindows1252(data []byte) (string, error) {
	var b strings.Builder
	b.Grow(len(data) + len(data)/8)
	for _, c := range data {
		switch {
		case c < 0x80 || c >= 0xA0:
			b.WriteRune(rune(c))
		case windows1252[c-0x80] != 0:
			b.WriteRune(windows1252[c-0x80])
		default:
			return "", errors.New("Die Datei enthält Zeichen, die es in Windows-1252 nicht gibt. Bitte als UTF-8 speichern.")
		}
	}
	return b.String(), nil
}

// guessDelimiter zählt in der ersten nicht leeren Zeile die Kandidaten
// außerhalb von Anführungszeichen.
func guessDelimiter(text string) string {
	line := ""
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			line = l
			break
		}
	}
	count := map[rune]int{}
	quoted := false
	for _, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
		case !quoted && (r == ';' || r == ',' || r == '\t'):
			count[r]++
		}
	}
	best, n := ";", count[';']
	if count['\t'] > n {
		best, n = "\t", count['\t']
	}
	if count[','] > n {
		best = ","
	}
	return best
}

// readImportTable liest die Datei. delimiter und charset leer heißt:
// erkennen. header: Die erste Zeile enthält Überschriften.
func readImportTable(data []byte, delimiter, charset string, header bool) (*importTable, error) {
	if len(data) == 0 {
		return nil, errors.New("Die Datei ist leer.")
	}
	if len(data) > importMaxBytes {
		return nil, errors.New("Die Datei ist größer als 1 MB.")
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("Das ist keine Textdatei (CSV). Tabellen bitte als CSV speichern.")
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	t := &importTable{}
	var text string
	switch charset {
	case "":
		if utf8.Valid(data) {
			t.Charset, text = "utf-8", string(data)
		} else {
			s, err := decodeWindows1252(data)
			if err != nil {
				return nil, err
			}
			t.Charset, text = "windows-1252", s
		}
	case "utf-8":
		if !utf8.Valid(data) {
			return nil, errors.New("Die Datei ist kein gültiges UTF-8. Bitte den Zeichensatz Windows-1252 wählen.")
		}
		t.Charset, text = "utf-8", string(data)
	case "windows-1252":
		s, err := decodeWindows1252(data)
		if err != nil {
			return nil, err
		}
		t.Charset, text = "windows-1252", s
	default:
		return nil, errors.New("Unbekannter Zeichensatz.")
	}
	switch delimiter {
	case "":
		t.Delimiter = guessDelimiter(text)
	case ";", ",", "\t":
		t.Delimiter = delimiter
	default:
		return nil, errors.New("Unbekanntes Trennzeichen.")
	}
	r := csv.NewReader(strings.NewReader(text))
	r.Comma = rune(t.Delimiter[0])
	r.FieldsPerRecord = -1
	first := true
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				return nil, fmt.Errorf("Zeile %d ist kein gültiges CSV (Anführungszeichen prüfen).", pe.StartLine)
			}
			return nil, errors.New("Die Datei ist kein gültiges CSV.")
		}
		line, _ := r.FieldPos(0)
		empty := true
		for i := range rec {
			rec[i] = strings.TrimSpace(rec[i])
			if rec[i] != "" {
				empty = false
			}
			if utf8.RuneCountInString(rec[i]) > importMaxCell {
				return nil, fmt.Errorf("Zeile %d enthält eine Zelle mit mehr als 500 Zeichen.", line)
			}
		}
		if empty {
			continue
		}
		if len(rec) > importMaxColumns {
			return nil, errors.New("Die Datei hat mehr als 40 Spalten.")
		}
		if len(rec) > t.Columns {
			t.Columns = len(rec)
		}
		if first && header {
			t.Header = rec
			first = false
			continue
		}
		first = false
		if len(t.Rows) >= importMaxRows {
			return nil, errors.New("Die Datei hat mehr als 500 Zeilen. Bitte teilen.")
		}
		t.Rows = append(t.Rows, rec)
		t.Lines = append(t.Lines, line)
	}
	if len(t.Rows) == 0 {
		return nil, errors.New("Die Datei enthält keine Datenzeilen.")
	}
	return t, nil
}

var (
	importDayISO    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	importDayGerman = regexp.MustCompile(`^(\d{1,2})\.(\d{1,2})\.(\d{4})$`)
)

// importDay bringt ein Datum aus der Datei in die Form JJJJ-MM-TT. Erlaubt
// sind TT.MM.JJJJ, T.M.JJJJ und JJJJ-MM-TT, nichts sonst: Zweistellige Jahre
// und die Tageszahlen der Tabellenprogramme wären geraten.
func importDay(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	if importDayISO.MatchString(s) {
		return s, true
	}
	m := importDayGerman.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	d, _ := strconv.Atoi(m[1])
	mo, _ := strconv.Atoi(m[2])
	return fmt.Sprintf("%s-%02d-%02d", m[3], mo, d), true
}

// importFields sind die Felder, denen eine Spalte zugeordnet werden kann, in
// der Reihenfolge der Oberfläche. „einheit“ wird über Kennung oder Namen
// aufgelöst und sonst zu einheit_text.
var importFields = []string{"vorname", "nachname", "beginn", "befristet_bis", "personalnummer", "titel", "einheit", "hinweis"}

// importAliases: übliche Überschriften je Feld (klein, ohne Leer- und
// Sonderzeichen), deutsch und englisch.
var importAliases = map[string][]string{
	"vorname":        {"vorname", "vornamen", "rufname", "firstname", "givenname", "forename"},
	"nachname":       {"nachname", "name", "familienname", "zuname", "lastname", "surname", "familyname"},
	"beginn":         {"beginn", "eintritt", "eintrittsdatum", "ersterarbeitstag", "arbeitsbeginn", "startdatum", "start", "startdate", "firstday", "entrydate"},
	"befristet_bis":  {"befristetbis", "befristung", "befristet", "vertragsende", "ende", "enddatum", "enddate", "limiteduntil"},
	"personalnummer": {"personalnummer", "personalnr", "persnr", "pnr", "employeeid", "employeenumber", "staffnumber"},
	"titel":          {"stellenbezeichnung", "stelle", "funktion", "titel", "position", "taetigkeit", "tätigkeit", "jobtitle", "title"},
	"einheit":        {"einheit", "organisationseinheit", "abteilung", "bereich", "kostenstelle", "amt", "team", "unit", "department", "costcenter"},
	"hinweis":        {"hinweis", "hinweise", "bemerkung", "bemerkungen", "anmerkung", "notiz", "note", "notes", "remark", "comment"},
}

func importHeaderKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r > 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// suggestMapping schlägt je Feld eine Spalte vor: zuerst nach der gemerkten
// Zuordnung (Feld → Überschrift), dann nach üblichen Überschriften. Jede
// Spalte höchstens einmal.
func suggestMapping(header []string, saved map[string]string) map[string]int {
	out := map[string]int{}
	used := map[int]bool{}
	keys := make([]string, len(header))
	for i, h := range header {
		keys[i] = importHeaderKey(h)
	}
	for _, f := range importFields {
		want := importHeaderKey(saved[f])
		if want == "" {
			continue
		}
		for i, k := range keys {
			if k == want && !used[i] {
				out[f], used[i] = i, true
				break
			}
		}
	}
	for _, f := range importFields {
		if _, ok := out[f]; ok {
			continue
		}
	alias:
		for _, a := range importAliases[f] {
			for i, k := range keys {
				if k == a && !used[i] {
					out[f], used[i] = i, true
					break alias
				}
			}
		}
	}
	return out
}

// importFileName: Name der Datei für Vermerk und Audit-Log, ohne Pfad und
// Steuerzeichen, höchstens 100 Zeichen.
func importFileName(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xA0) || r == 0x2028 || r == 0x2029 || r == 0x202E {
			continue
		}
		if n == 100 {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}
