// SPDX-License-Identifier: AGPL-3.0-only

// Macht aus docs/handbuch.md und docs/handbook.md je eine eigenständige
// HTML-Seite (docs/handbuch.html, docs/handbook.html): ohne fremde Dateien,
// hell und dunkel, mit Inhaltsverzeichnis. Aufruf aus dem Wurzelordner:
//
//	go run ./tools/handbuch          # schreibt die HTML-Dateien
//	go run ./tools/handbuch -pruefen # Fehler, wenn sie nicht zum Markdown passen
//
// Verstanden wird nur, was die Handbücher benutzen: Überschriften, Absätze,
// Listen (auch nummeriert, mit Folgezeilen), Tabellen, `Code`, **fett**.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"html"
	"os"
	"regexp"
	"strings"
)

type seite struct {
	quelle, ziel, sprache, inhalt, fuss string
}

var seiten = []seite{
	{"docs/handbuch.md", "docs/handbuch.html", "de", "Inhalt", "OpenExclusa · Garrulus IT · Lizenz AGPL-3.0-only"},
	{"docs/handbook.md", "docs/handbook.html", "en", "Contents", "OpenExclusa · Garrulus IT · Licence AGPL-3.0-only"},
}

func main() {
	pruefen := flag.Bool("pruefen", false, "nur prüfen, ob die HTML-Dateien aktuell sind")
	flag.Parse()
	falsch := 0
	for _, s := range seiten {
		md, err := os.ReadFile(s.quelle)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		out := Seite(string(md), s.sprache, s.inhalt, s.fuss)
		if *pruefen {
			alt, _ := os.ReadFile(s.ziel)
			if !bytes.Equal(alt, []byte(out)) {
				fmt.Fprintf(os.Stderr, "%s passt nicht zu %s: go run ./tools/handbuch\n", s.ziel, s.quelle)
				falsch++
			}
			continue
		}
		if err := os.WriteFile(s.ziel, []byte(out), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("geschrieben:", s.ziel)
	}
	if falsch > 0 {
		os.Exit(1)
	}
}

var (
	reCode = regexp.MustCompile("`([^`]+)`")
	reFett = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	reNum  = regexp.MustCompile(`^(\d+)\. `)
)

// inline: maskieren, dann `Code` und **fett**.
func inline(s string) string {
	var teile []string
	rest := s
	for {
		m := reCode.FindStringSubmatchIndex(rest)
		if m == nil {
			teile = append(teile, fett(html.EscapeString(rest)))
			break
		}
		teile = append(teile, fett(html.EscapeString(rest[:m[0]])), "<code>"+html.EscapeString(rest[m[2]:m[3]])+"</code>")
		rest = rest[m[1]:]
	}
	return strings.Join(teile, "")
}

func fett(s string) string { return reFett.ReplaceAllString(s, "<strong>$1</strong>") }

func anker(t string) string {
	t = strings.ToLower(t)
	var b strings.Builder
	for _, r := range t {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == 'ä':
			b.WriteString("ae")
		case r == 'ö':
			b.WriteString("oe")
		case r == 'ü':
			b.WriteString("ue")
		case r == 'ß':
			b.WriteString("ss")
		case r == ' ' || r == '-':
			if !strings.HasSuffix(b.String(), "-") {
				b.WriteRune('-')
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// Seite wandelt das Markdown in eine vollständige HTML-Seite.
func Seite(md, sprache, inhaltTitel, fuss string) string {
	zeilen := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	var body, toc strings.Builder
	titel := ""
	i := 0
	absatz := func(text []string) {
		if len(text) > 0 {
			body.WriteString("<p>" + inline(strings.Join(text, " ")) + "</p>\n")
		}
	}
	var text []string
	for i < len(zeilen) {
		z := zeilen[i]
		switch {
		case strings.TrimSpace(z) == "":
			absatz(text)
			text = nil
			i++
		case strings.HasPrefix(z, "# "):
			absatz(text)
			text = nil
			titel = strings.TrimSpace(z[2:])
			body.WriteString("<h1>" + inline(titel) + "</h1>\n")
			i++
		case strings.HasPrefix(z, "## "):
			absatz(text)
			text = nil
			h := strings.TrimSpace(z[3:])
			body.WriteString(`<h2 id="` + anker(h) + `">` + inline(h) + "</h2>\n")
			toc.WriteString(`<li><a href="#` + anker(h) + `">` + inline(h) + "</a></li>\n")
			i++
		case strings.HasPrefix(z, "|"):
			absatz(text)
			text = nil
			body.WriteString(`<div class="tabelle" tabindex="0"><table>` + "\n")
			kopf := true
			for i < len(zeilen) && strings.HasPrefix(zeilen[i], "|") {
				zellen := strings.Split(strings.Trim(strings.TrimSpace(zeilen[i]), "|"), "|")
				i++
				if strings.Trim(strings.Join(zellen, ""), " -:") == "" {
					continue
				}
				tag := "td"
				if kopf {
					tag = "th"
				}
				body.WriteString("<tr>")
				for _, c := range zellen {
					body.WriteString("<" + tag + ">" + inline(strings.TrimSpace(c)) + "</" + tag + ">")
				}
				body.WriteString("</tr>\n")
				kopf = false
			}
			body.WriteString("</table></div>\n")
		case strings.HasPrefix(z, "- ") || reNum.MatchString(z):
			absatz(text)
			text = nil
			tag := "ul"
			if !strings.HasPrefix(z, "- ") {
				tag = "ol"
			}
			body.WriteString("<" + tag + ">\n")
			for i < len(zeilen) {
				z := zeilen[i]
				var punkt string
				switch {
				case tag == "ul" && strings.HasPrefix(z, "- "):
					punkt = z[2:]
				case tag == "ol" && reNum.MatchString(z):
					punkt = z[len(reNum.FindString(z)):]
				default:
					punkt = ""
				}
				if punkt == "" {
					break
				}
				i++
				for i < len(zeilen) && strings.HasPrefix(zeilen[i], "  ") && strings.TrimSpace(zeilen[i]) != "" {
					punkt += " " + strings.TrimSpace(zeilen[i])
					i++
				}
				body.WriteString("<li>" + inline(punkt) + "</li>\n")
			}
			body.WriteString("</" + tag + ">\n")
		default:
			text = append(text, strings.TrimSpace(z))
			i++
		}
	}
	absatz(text)
	var out strings.Builder
	out.WriteString(`<!DOCTYPE html>
<html lang="` + sprache + `">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>` + html.EscapeString(titel) + ` · OpenExclusa</title>
<style>
:root { --grund: #eef2f6; --flaeche: #ffffff; --text: #14202e; --leise: #526172; --marke: #0b6a8a; --linie: #d4dce5; --code: #e6edf3; color-scheme: light dark; }
@media (prefers-color-scheme: dark) { :root { --grund: #0e1621; --flaeche: #16212e; --text: #e4ebf2; --leise: #94a6ba; --marke: #5cc3e4; --linie: #2a3a4c; --code: #1f2d3c; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--grund); color: var(--text); font: 16px/1.6 "D-DIN", "DIN Alternate", "Segoe UI", Arial, sans-serif; }
header { background: #10233a; color: #ffffff; padding: 14px 24px; border-bottom: 4px solid #0b6a8a; font-size: 20px; }
header b { font-weight: 700; } header span { font-weight: 400; }
main { max-width: 900px; margin: 24px auto; background: var(--flaeche); padding: 24px 32px; border-top: 4px solid var(--marke); }
h1 { margin-top: 0; font-size: 28px; } h2 { margin-top: 36px; padding-top: 8px; border-top: 1px solid var(--linie); font-size: 21px; }
a { color: var(--marke); } a:focus-visible { outline: 3px solid var(--marke); outline-offset: 2px; }
code { background: var(--code); padding: 1px 5px; font-family: "JetBrains Mono", Consolas, monospace; font-size: 0.9em; overflow-wrap: anywhere; }
nav { background: var(--grund); padding: 8px 20px; margin-bottom: 16px; } nav p { margin: 0 0 4px; color: var(--leise); }
nav ul { margin: 0; padding-left: 20px; }
.tabelle { overflow-x: auto; } table { border-collapse: collapse; width: 100%; font-size: 15px; }
th, td { text-align: left; vertical-align: top; border-bottom: 1px solid var(--linie); padding: 6px 10px; }
th { color: var(--leise); font-weight: 700; text-transform: uppercase; font-size: 13px; letter-spacing: 0.04em; }
li { margin-bottom: 6px; }
footer { text-align: center; color: var(--leise); font-size: 14px; padding: 12px 0 32px; }
@media (max-width: 640px) { main { margin: 0; padding: 16px; } }
@media print { header, nav { display: none; } main { margin: 0; border: 0; max-width: none; } body { background: #fff; color: #000; } }
</style>
</head>
<body>
<header><b>Open</b><span>Exclusa</span></header>
<main>
`)
	b := body.String()
	// Inhaltsverzeichnis nach der Hauptüberschrift.
	if j := strings.Index(b, "</h1>\n"); j >= 0 && toc.Len() > 0 {
		b = b[:j+6] + `<nav aria-label="` + html.EscapeString(inhaltTitel) + `"><p>` + html.EscapeString(inhaltTitel) + "</p><ul>\n" + toc.String() + "</ul></nav>\n" + b[j+6:]
	}
	out.WriteString(b)
	out.WriteString("</main>\n<footer>" + html.EscapeString(fuss) + "</footer>\n</body>\n</html>\n")
	return out.String()
}
