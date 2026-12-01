// SPDX-License-Identifier: AGPL-3.0-only

package marke

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"image"
	"image/png"
	"io"
	"regexp"
	"strings"
)

// Logos sind fremde Eingaben: PNG wird mit Pixelgrenze dekodiert und neu
// kodiert (keine Zusatzblöcke, keine Metadaten), SVG wird geparst und nur mit
// erlaubten Elementen und Attributen neu geschrieben (keine Skripte, keine
// Verweise nach außen, kein style). Angezeigt werden Logos nur als <img>.

const (
	MaxPixel = 2_000_000
	MaxSeite = 2048
)

// PruefeLogo prüft und schreibt ein Logo neu.
func PruefeLogo(typ string, data []byte) (*Bild, error) {
	if len(data) == 0 || len(data) > MaxLogo {
		return nil, ungueltig("Logo fehlt oder ist größer als 256 kB")
	}
	var out []byte
	var err error
	switch typ {
	case "image/png":
		out, err = pngNeu(data)
	case "image/svg+xml":
		out, err = SVGNeu(data)
	default:
		return nil, ungueltig("Logo bitte als PNG oder SVG")
	}
	if err != nil {
		return nil, err
	}
	if len(out) > 2*MaxLogo {
		return nil, ungueltig("Logo zu groß")
	}
	sum := sha256.Sum256(out)
	return &Bild{Typ: typ, Daten: out, SHA256: hex.EncodeToString(sum[:])}, nil
}

func pngNeu(data []byte) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, ungueltig("PNG lässt sich nicht lesen")
		}
	}()
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, ungueltig("PNG lässt sich nicht lesen")
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > MaxSeite || cfg.Height > MaxSeite || cfg.Width*cfg.Height > MaxPixel {
		return nil, ungueltig("PNG höchstens %d × %d Pixel", MaxSeite, MaxSeite)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, ungueltig("PNG lässt sich nicht lesen")
	}
	var b bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&b, img.(image.Image)); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

var svgElemente = map[string]bool{
	"svg": true, "g": true, "path": true, "rect": true, "circle": true, "ellipse": true, "line": true, "polyline": true,
	"polygon": true, "title": true, "desc": true, "defs": true, "lineargradient": true, "radialgradient": true, "stop": true,
	"clippath": true,
}

var svgAttribute = map[string]bool{
	"id": true, "viewbox": true, "width": true, "height": true, "x": true, "y": true, "x1": true, "y1": true, "x2": true, "y2": true,
	"cx": true, "cy": true, "r": true, "rx": true, "ry": true, "d": true, "points": true, "transform": true, "fill": true,
	"fill-opacity": true, "fill-rule": true, "stroke": true, "stroke-width": true, "stroke-opacity": true, "stroke-linecap": true,
	"stroke-linejoin": true, "stroke-miterlimit": true, "stroke-dasharray": true, "opacity": true, "clip-path": true,
	"clip-rule": true, "offset": true, "stop-color": true, "stop-opacity": true, "gradientunits": true, "gradienttransform": true,
	"fx": true, "fy": true, "preserveaspectratio": true, "version": true,
}

// Werte: Zahlen, Farben, Pfade, Transformationen und Verweise nur auf eigene
// IDs (url(#id)). Nichts mit Doppelpunkt, Semikolon, Klammern außer url(#…)
// und den Transformationen.
var (
	svgWert     = regexp.MustCompile(`^[-+0-9a-zA-Z#.,%\s()]*$`)
	svgURL      = regexp.MustCompile(`url\s*\(`)
	svgEigene   = regexp.MustCompile(`^url\(#[A-Za-z][-A-Za-z0-9_]{0,63}\)$`)
	svgID       = regexp.MustCompile(`^[A-Za-z][-A-Za-z0-9_]{0,63}$`)
	svgVerboten = regexp.MustCompile(`(?i)(javascript|data|expression|script|http|file)`)
)

// SVGNeu schreibt ein SVG nur mit erlaubten Teilen neu.
func SVGNeu(data []byte) ([]byte, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.Entity = map[string]string{}
	var out bytes.Buffer
	enc := xml.NewEncoder(&out)
	depth, skip, elems := 0, 0, 0
	rootSeen := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ungueltig("SVG lässt sich nicht lesen")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			elems++
			if depth > 32 || elems > 5000 {
				return nil, ungueltig("SVG zu komplex")
			}
			name := strings.ToLower(t.Name.Local)
			if skip > 0 || !svgElemente[name] || (t.Name.Space != "" && t.Name.Space != "http://www.w3.org/2000/svg") {
				skip++
				continue
			}
			if depth == 1 {
				if name != "svg" {
					return nil, ungueltig("SVG muss mit <svg> beginnen")
				}
				rootSeen = true
			}
			n := xml.StartElement{Name: xml.Name{Local: t.Name.Local}}
			if depth == 1 {
				n.Attr = append(n.Attr, xml.Attr{Name: xml.Name{Local: "xmlns"}, Value: "http://www.w3.org/2000/svg"})
			}
			for _, a := range t.Attr {
				an := strings.ToLower(a.Name.Local)
				if a.Name.Space != "" || !svgAttribute[an] || len(a.Value) > 20000 {
					continue
				}
				v := strings.TrimSpace(a.Value)
				if an == "id" {
					if !svgID.MatchString(v) {
						continue
					}
				} else if svgURL.MatchString(v) {
					if !svgEigene.MatchString(v) {
						continue
					}
				} else if !svgWert.MatchString(v) || svgVerboten.MatchString(v) {
					continue
				}
				n.Attr = append(n.Attr, xml.Attr{Name: xml.Name{Local: a.Name.Local}, Value: v})
			}
			if err := enc.EncodeToken(n); err != nil {
				return nil, err
			}
		case xml.EndElement:
			depth--
			if skip > 0 {
				skip--
				continue
			}
			if err := enc.EncodeToken(xml.EndElement{Name: xml.Name{Local: t.Name.Local}}); err != nil {
				return nil, err
			}
		case xml.CharData:
			if skip > 0 || depth == 0 {
				continue
			}
			if err := enc.EncodeToken(xml.CharData(bytes.TrimSpace(t))); err != nil {
				return nil, err
			}
		}
		// Kommentare, Verarbeitungsanweisungen, DOCTYPE fallen weg.
	}
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	if !rootSeen || depth != 0 {
		return nil, ungueltig("SVG unvollständig")
	}
	return out.Bytes(), nil
}
