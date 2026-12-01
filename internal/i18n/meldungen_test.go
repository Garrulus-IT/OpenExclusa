// SPDX-License-Identifier: AGPL-3.0-only

package i18n

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// Pakete, deren Meldungen Nutzer in der Oberfläche sehen. update (Befehle auf
// der Konsole) und db (Migrationen) bleiben deutsch.
// Die Meldungen des Moduls erscheinungsbild prüft TestMeldungenErscheinungsbild.
var meldungsPakete = []string{"server", "ad", "auth", "oidc", "verzeichnis", "netzfreigabe", "mail", "pki"}

var formatVerb = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)

// vorlageAus macht aus einem Format oder einer Verkettung eine Vorlage mit {1}, {2} …
type teil struct {
	text  string
	frei  bool // veränderlicher Teil
	verbs bool // text ist ein Format von fmt
}

func vorlageAus(teile []teil) string {
	var b strings.Builder
	n := 0
	for _, t := range teile {
		if t.frei {
			n++
			b.WriteString("{" + strconv.Itoa(n) + "}")
			continue
		}
		if t.verbs {
			b.WriteString(formatVerb.ReplaceAllStringFunc(t.text, func(v string) string {
				if v == "%%" {
					return "%"
				}
				n++
				return "{" + strconv.Itoa(n) + "}"
			}))
			continue
		}
		b.WriteString(t.text)
	}
	return b.String()
}

// zerlege liefert die Teile eines Ausdrucks: Zeichenketten, Verkettungen und
// fmt.Sprintf. ok ist false, wenn kein fester Text darin steckt.
func zerlege(e ast.Expr) ([]teil, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, err := strconv.Unquote(x.Value)
			if err == nil {
				return []teil{{text: s}}, true
			}
		}
	case *ast.ParenExpr:
		return zerlege(x.X)
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			a, okA := zerlege(x.X)
			b, okB := zerlege(x.Y)
			if !okA {
				a = []teil{{frei: true}}
			}
			if !okB {
				b = []teil{{frei: true}}
			}
			return append(a, b...), okA || okB
		}
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "fmt" && (sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Errorf") && len(x.Args) > 0 {
				if t, ok := zerlege(x.Args[0]); ok && len(t) == 1 && !t[0].frei {
					return []teil{{text: t[0].text, verbs: true}}, true
				}
			}
		}
	}
	return nil, false
}

func deutsch(s string) bool {
	s = platzhalter.ReplaceAllString(s, "")
	r := []rune(strings.TrimLeft(s, " :;,.-"))
	return len(r) > 1 && unicode.IsLetter(r[0]) && strings.ContainsAny(s, " ")
}

func grossAnfang(s string) bool {
	r := []rune(strings.TrimSpace(s))
	return len(r) > 0 && unicode.IsUpper(r[0])
}

// meldungenImCode sammelt die Meldungen aus dem Go-Code der Pakete.
func meldungenImCode(t *testing.T) map[string]string {
	t.Helper()
	gefunden := map[string]string{}
	add := func(e ast.Expr, wo string, nurGross bool) {
		teile, ok := zerlege(e)
		if !ok {
			return
		}
		v := vorlageAus(teile)
		if !deutsch(v) || (nurGross && !grossAnfang(v)) {
			return
		}
		if _, da := gefunden[v]; !da {
			gefunden[v] = wo
		}
	}
	for _, pkg := range meldungsPakete {
		dir := filepath.Join("..", pkg)
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("Paket %s nicht gefunden", pkg)
		}
		for _, p := range files {
			if strings.HasSuffix(p, "_test.go") {
				continue
			}
			fs := token.NewFileSet()
			f, err := parser.ParseFile(fs, p, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if n == nil {
					return true
				}
				wo := fs.Position(n.Pos()).String()
				switch x := n.(type) {
				case *ast.CallExpr:
					name := ""
					switch fn := x.Fun.(type) {
					case *ast.Ident:
						name = fn.Name
					case *ast.SelectorExpr:
						name = fn.Sel.Name
						if id, ok := fn.X.(*ast.Ident); ok {
							name = id.Name + "." + fn.Sel.Name
						}
					}
					switch {
					case name == "writeError" && len(x.Args) == 3:
						add(x.Args[2], wo, false)
					case (name == "badRequest" || name == "fail" || name == "fehler" || strings.HasSuffix(name, ".Melde")) && len(x.Args) == 1:
						add(x.Args[0], wo, false)
					case strings.HasSuffix(name, ".laufFehler") && len(x.Args) == 4:
						add(x.Args[3], wo, false)
					case name == "errors.New" || name == "fmt.Errorf":
						add(x, wo, true)
					case name == "append" && len(x.Args) >= 2:
						if sel, ok := x.Args[0].(*ast.SelectorExpr); ok && (sel.Sel.Name == "Meldungen" || sel.Sel.Name == "Hinweise") {
							for _, a := range x.Args[1:] {
								if cl, ok := a.(*ast.CompositeLit); ok {
									if id, ok := cl.Type.(*ast.Ident); ok && id.Name == "Fund" && len(cl.Elts) == 2 {
										add(cl.Elts[1], wo, false)
									}
									continue
								}
								add(a, wo, false)
							}
						}
					}
				case *ast.CompositeLit:
					for _, el := range x.Elts {
						if kv, ok := el.(*ast.KeyValueExpr); ok {
							if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "msg" {
								add(kv.Value, wo, false)
							}
						}
					}
					id, ok := x.Type.(*ast.Ident)
					if !ok {
						return true
					}
					switch id.Name {
					case "apiError":
						if len(x.Elts) == 2 {
							add(x.Elts[1], wo, false)
						}
					case "Fund":
						if len(x.Elts) == 2 {
							add(x.Elts[1], wo, false)
						}
					case "Fehler":
						for _, el := range x.Elts {
							if kv, ok := el.(*ast.KeyValueExpr); ok {
								if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Text" {
									add(kv.Value, wo, false)
								}
							}
						}
					}
				case *ast.AssignStmt:
					// Meldungen, die erst in einer Variablen landen
					for i, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok && (id.Name == "text" || id.Name == "msg") && i < len(x.Rhs) {
							add(x.Rhs[i], wo, false)
						}
					}
					// Tabellen mit Meldungen (z. B. entbehrliche Abrufe)
					for i, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok && id.Name == "entbehrlich" && i < len(x.Rhs) {
							if cl, ok := x.Rhs[i].(*ast.CompositeLit); ok {
								for _, el := range cl.Elts {
									if kv, ok := el.(*ast.KeyValueExpr); ok {
										add(kv.Value, wo, false)
									}
								}
							}
						}
					}
				}
				return true
			})
		}
	}
	return gefunden
}

var raise = regexp.MustCompile(`RAISE EXCEPTION '((?:[^']|'')*)'`)

// meldungenInMigrationen sammelt RAISE EXCEPTION aus den Migrationen.
func meldungenInMigrationen(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "db", "migrations", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatal("keine Migrationen gefunden")
	}
	gefunden := map[string]string{}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range raise.FindAllStringSubmatch(string(b), -1) {
			s := strings.ReplaceAll(m[1], "''", "'")
			n := 0
			var v strings.Builder
			for i := 0; i < len(s); i++ {
				if s[i] == '%' {
					if i+1 < len(s) && s[i+1] == '%' {
						v.WriteByte('%')
						i++
						continue
					}
					n++
					v.WriteString("{" + strconv.Itoa(n) + "}")
					continue
				}
				v.WriteByte(s[i])
			}
			if _, da := gefunden[v.String()]; !da {
				gefunden[v.String()] = filepath.Base(p)
			}
		}
	}
	return gefunden
}

// Weitere Texte, die als Teil einer Meldung erscheinen (Feldnamen in der
// Liste der Änderungen beim Import).
var meldungsTeile = []string{"{1}: {2} → {3}", "Seriennummer", "Kaufdatum", "Garantie bis", "Bestellnummer", "Rechnungsnummer", "Preis", "Standort", "Lieferant", "leer"}

func TestMeldungenVollstaendig(t *testing.T) {
	katalog := meldungVorlagen()
	alle := meldungenImCode(t)
	for k, v := range meldungenInMigrationen(t) {
		alle[k] = v
	}
	for _, k := range meldungsTeile {
		alle[k] = "meldungsTeile"
	}
	var fehlt []string
	for k, wo := range alle {
		if _, ok := katalog[k]; !ok {
			fehlt = append(fehlt, strconv.Quote(k)+"  // "+wo)
		}
	}
	sort.Strings(fehlt)
	if len(fehlt) > 0 {
		if os.Getenv("MELDUNGEN_LISTE") != "" {
			m := map[string]string{}
			for k := range alle {
				if _, ok := katalog[k]; !ok {
					m[k] = ""
				}
			}
			b, _ := json.MarshalIndent(m, "", "  ")
			os.WriteFile(os.Getenv("MELDUNGEN_LISTE"), b, 0o644)
		}
		t.Fatalf("%d Meldungen ohne englische Fassung in meldungen_en.json:\n%s", len(fehlt), strings.Join(fehlt, "\n"))
	}
	if len(alle) < 100 {
		t.Fatalf("nur %d Meldungen gefunden; findet die Suche noch alles?", len(alle))
	}
}

func TestMeldungenKatalog(t *testing.T) {
	for de, en := range meldungVorlagen() {
		if strings.TrimSpace(en) == "" {
			t.Errorf("leere Übersetzung für %q", de)
			continue
		}
		if strings.ContainsAny(en, "äöüÄÖÜß") {
			t.Errorf("Umlaut in der englischen Fassung von %q: %q", de, en)
		}
		pd := platzhalter.FindAllString(de, -1)
		pe := platzhalter.FindAllString(en, -1)
		sort.Strings(pd)
		sort.Strings(pe)
		if strings.Join(pd, ",") != strings.Join(pe, ",") {
			t.Errorf("Platzhalter passen nicht: %q → %q", de, en)
		}
	}
}

func TestMeldungUebersetzen(t *testing.T) {
	cases := []struct{ de, en string }{
		{"Nicht gefunden.", "Not found."},
		{"Ungültige Nummer: AB-12", "Invalid number: AB-12"},
		{"Inventarnummer steht schon in Zeile 7.", "Asset tag already appears in row 7."},
		{"Seriennummer: leer → X1", "Serial number: empty → X1"},
		{"ganz unbekannt", "ganz unbekannt"},
	}
	for _, c := range cases {
		if got := Meldung("en", c.de); got != c.en {
			t.Errorf("Meldung(en, %q) = %q, erwartet %q", c.de, got, c.en)
		}
		if got := Meldung("de", c.de); got != c.de {
			t.Errorf("Deutsch verändert: %q", got)
		}
	}
	if got := Meldungen("en", []string{"Nicht gefunden."}); got[0] != "Not found." {
		t.Errorf("Meldungen: %v", got)
	}
}
