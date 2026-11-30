// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Basis-Pfad: OpenExclusa kann unter einem Unterpfad laufen, etwa
// https://firma.example/inventar/ hinter einem vorhandenen Webserver. Der Pfad
// kommt aus BaseURL. Intern arbeitet alles ab „/“: Eingehende Anfragen
// verlieren den Basis-Pfad (stripBase), ausgehende Adressen bekommen ihn
// zurück: Location-Köpfe (baseWriter), index.html
// (withBase), Cookies (cookiePath) und absolute Adressen (absURL). Die
// Oberfläche im Browser liest den Pfad aus <meta name="basis">.

// basePath: Basis-Pfad ohne Schrägstrich am Ende, "" für die Wurzel.
func basePath(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

// validBasePath: nur einfache Pfade aus Buchstaben, Ziffern, „-“, „_“ und „/“.
var basePathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)*$`)

func validBasePath(p string) bool { return basePathPattern.MatchString(p) }

// CheckBaseURL prüft die öffentliche Adresse wie New (auch für
// „openexclusa pruefen“): https, http nur für localhost, einfacher Pfad.
func CheckBaseURL(u *url.URL) error {
	if u == nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		return errors.New("BaseURL muss https sein (http nur für localhost)")
	}
	if u.RawQuery != "" || u.Fragment != "" || !validBasePath(basePath(u)) {
		return errors.New("BaseURL: Pfad nur aus Buchstaben, Ziffern, - und _ (z. B. https://firma.example/inventar), ohne ? und #")
	}
	return nil
}

func (s *Server) cookiePath() string {
	if s.base == "" {
		return "/"
	}
	return s.base + "/"
}

// ck: Name eines Cookies. „__Host-“ verlangt Path=/; unter einem Basis-Pfad
// gilt deshalb „__Secure-“ (ebenfalls nur über HTTPS, aber mit Pfad).
func (s *Server) ck(name string) string {
	if s.base != "" {
		return strings.Replace(name, "__Host-", "__Secure-", 1)
	}
	return name
}

// stripBase nimmt den Basis-Pfad von eingehenden Anfragen ab. Anfragen
// außerhalb davon gibt es nicht (404); „/inventar“ ohne Schrägstrich leitet weiter.
func (s *Server) stripBase(next http.Handler) http.Handler {
	if s.base == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == s.base {
			http.Redirect(w, r, s.base+"/", http.StatusMovedPermanently)
			return
		}
		if !strings.HasPrefix(p, s.base+"/") {
			http.NotFound(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		u := *r.URL
		u.Path = strings.TrimPrefix(p, s.base)
		if u.RawPath != "" {
			u.RawPath = strings.TrimPrefix(u.RawPath, s.base)
		}
		r2.URL = &u
		r2.RequestURI = u.RequestURI()
		next.ServeHTTP(&baseWriter{ResponseWriter: w, base: s.base}, r2)
	})
}

// baseWriter setzt den Basis-Pfad vor Weiterleitungen auf eigene Pfade.
type baseWriter struct {
	http.ResponseWriter
	base string
}

func (b *baseWriter) WriteHeader(code int) {
	h := b.Header()
	if l := h.Get("Location"); strings.HasPrefix(l, "/") && !strings.HasPrefix(l, "//") && !strings.HasPrefix(l, b.base+"/") {
		h.Set("Location", b.base+l)
	}
	b.ResponseWriter.WriteHeader(code)
}

func (b *baseWriter) Write(p []byte) (int, error) {
	return b.ResponseWriter.Write(p)
}

// Unwrap für http.ResponseController (Fristen bei langen Downloads).
func (b *baseWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

// ownAttr: Attribute mit eigener Adresse ab „/“ (nicht „//“) in index.html,
// die nur Text des Produkts enthält.
var ownAttr = regexp.MustCompile(`( (?:href|src|action|formaction|poster)=")/([^/])`)

// withBase setzt den Basis-Pfad vor eigene Adressen in HTML.
func withBase(base string, html []byte) []byte {
	if base == "" {
		return html
	}
	return ownAttr.ReplaceAll(html, []byte("${1}"+base+"/${2}"))
}

// baseMeta: Basis-Pfad für die Oberfläche im Browser.
func baseMeta(base string) string {
	return `<meta name="basis" content="` + html.EscapeString(base) + `">`
}

// indexWithBase: index.html der Oberfläche mit absoluten Adressen der Dateien
// (Vite baut relativ, damit es unter jedem Pfad passt) und dem Basis-Pfad.
func indexWithBase(base string, html []byte) []byte {
	html = withBase(base, html)
	html = bytes.ReplaceAll(html, []byte(`="./`), []byte(`="`+base+`/`))
	return bytes.Replace(html, []byte("<head>"), []byte("<head>"+baseMeta(base)), 1)
}
