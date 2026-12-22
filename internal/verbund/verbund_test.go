// SPDX-License-Identifier: AGPL-3.0-only

package verbund

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// vector: Prüfvektoren, in allen Repositories gleich. Wer hier rot wird, spricht
// den Vertrag anders als die übrigen Programme.
type vector struct {
	Now     time.Time `json:"jetzt"`
	Private string    `json:"privat"`
	Ephem   string    `json:"privat_antwort"`
	Request string    `json:"antrag"`
	Mark    string    `json:"kennzeichen"`
	Answer  string    `json:"antwort"`
	Secret  Secret    `json:"geheim"`
	// Arten: Schreibweise der Arten, die Programme heute sprechen, je ein Antrag.
	Kinds []struct {
		Kind    string `json:"art"`
		To      string `json:"an"`
		Request string `json:"antrag"`
		Mark    string `json:"kennzeichen"`
	} `json:"arten"`
}

var now = time.Date(2027, 1, 15, 9, 30, 0, 0, time.UTC)

func root(t testing.TB, ca bool) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Beispiel"}, NotBefore: now, NotAfter: now.AddDate(10, 0, 0), IsCA: ca, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestVektoren(t *testing.T) {
	const file = "testdata/vektoren.json"
	if os.Getenv("VERBUND_VEKTOREN_SCHREIBEN") == "ja" {
		v := vector{Now: now, Secret: Secret{Value: "bsp_0123456789", Tenant: "11111111-2222-4333-8444-555555555555", Data: map[string]string{"bereich": "Büro"}}}
		r, priv, err := NewRequest("beispiel-lesen", "beispielb", Party{"beispiela", "Beispiel A", "https://a.firma.example:8443", root(t, true)}, now)
		if err != nil {
			t.Fatal(err)
		}
		eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
		a, err := r.seal(Party{"beispielb", "Beispiel B", "https://b.firma.example/pfad", root(t, true)}, v.Secret, eph, make([]byte, 12))
		if err != nil {
			t.Fatal(err)
		}
		v.Private, v.Ephem, v.Request, v.Mark, v.Answer = b64(priv), b64(eph.Bytes()), string(r.Bytes()), r.Mark(), string(a)
		for _, k := range [][2]string{{"sensoren-lesen", "openwacht"}, {"alarme-senden", "openpforte"}, {"wissen-lesen", "openchronik"},
			{"tickets-person", "openpforte"}, {"verzeichnis", "einrichter"}, {"umschalter", "einrichter"}} {
			r, _, err := NewRequest(k[0], k[1], Party{"beispiela", "Beispiel A", "https://a.firma.example:8443", ""}, now)
			if err != nil {
				t.Fatal(err)
			}
			v.Kinds = append(v.Kinds, struct {
				Kind    string `json:"art"`
				To      string `json:"an"`
				Request string `json:"antrag"`
				Mark    string `json:"kennzeichen"`
			}{k[0], k[1], string(r.Bytes()), r.Mark()})
		}
		b, _ := json.MarshalIndent(v, "", "  ")
		os.WriteFile(file, append(b, '\n'), 0o644)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	r, err := ParseRequest([]byte(v.Request), v.Now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Mark() != v.Mark {
		t.Errorf("Kennzeichen %s, erwartet %s", r.Mark(), v.Mark)
	}
	a, err := ParseAnswer([]byte(v.Answer))
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := unb64(v.Private, 32)
	s, err := r.Open(priv, a, v.Now)
	if err != nil || !reflect.DeepEqual(*s, v.Secret) {
		t.Fatalf("öffnen: %+v %v", s, err)
	}
	// Und andersherum: dieselben Eingaben ergeben dieselbe Antwort.
	eb, _ := unb64(v.Ephem, 32)
	eph, _ := ecdh.X25519().NewPrivateKey(eb)
	nonce, _ := unb64(a.Nonce, 12)
	if got, err := r.seal(a.From, v.Secret, eph, nonce); err != nil || string(got) != v.Answer {
		t.Fatalf("schreiben: %v\n%s", err, got)
	}
}

// Je Art ein Antrag: gleiche Bytes, gleiche Schreibweise, gleiches Kennzeichen.
func TestVektorenArten(t *testing.T) {
	b, err := os.ReadFile("testdata/vektoren.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Kinds) == 0 {
		t.Fatal("keine Arten in den Prüfvektoren")
	}
	for _, k := range v.Kinds {
		r, err := ParseRequest([]byte(k.Request), v.Now)
		if err != nil {
			t.Errorf("%s: %v", k.Kind, err)
			continue
		}
		if r.Kind != k.Kind || r.To != k.To || r.Mark() != k.Mark {
			t.Errorf("%s an %s: %s %s %s", k.Kind, k.To, r.Kind, r.To, r.Mark())
		}
		if string(r.Bytes()) != k.Request {
			t.Errorf("%s: andere Bytes", k.Kind)
		}
	}
}

func pair(t testing.TB) (*Request, []byte, Party) {
	t.Helper()
	r, priv, err := NewRequest("geraete-lesen", "anbieter", Party{"frager", "Frager", "https://frager.example:8543", root(t, true)}, now)
	if err != nil {
		t.Fatal(err)
	}
	return r, priv, Party{"anbieter", "Anbieter", "https://anbieter.example", root(t, true)}
}

func TestAntwortNurFuerDiesenAntrag(t *testing.T) {
	r, priv, from := pair(t)
	secret := Secret{Value: "geheim-123"}
	b, err := r.Seal(from, secret)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "geheim-123") {
		t.Fatal("Geheimnis im Klartext")
	}
	open := func(r *Request, priv []byte, b []byte, at time.Time) error {
		a, err := ParseAnswer(b)
		if err != nil {
			return err
		}
		_, err = r.Open(priv, a, at)
		return err
	}
	if err := open(r, priv, b, now.Add(TTL-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := open(r, priv, b, now.Add(TTL)); !errors.Is(err, ErrExpired) {
		t.Errorf("abgelaufen: %v", err)
	}
	other, otherPriv, _ := pair(t)
	if err := open(other, otherPriv, b, now); !errors.Is(err, ErrMatch) {
		t.Errorf("fremder Antrag: %v", err)
	}
	if err := open(r, otherPriv, b, now); !errors.Is(err, ErrMatch) {
		t.Errorf("fremder Schlüssel: %v", err)
	}
	// Jede Änderung an einem offenen Feld fällt auf.
	var m map[string]any
	for name, change := range map[string]func(){
		"id":         func() { m["id"] = strings.Repeat("A", 22) },
		"art":        func() { m["art"] = "alles-schreiben" },
		"adresse":    func() { m["von"].(map[string]any)["adresse"] = "https://boese.example" },
		"name":       func() { m["von"].(map[string]any)["name"] = "Anders" },
		"wurzel":     func() { m["von"].(map[string]any)["wurzel"] = root(t, true) },
		"wurzel weg": func() { delete(m["von"].(map[string]any), "wurzel") },
		"produkt":    func() { m["von"].(map[string]any)["produkt"] = "frager" },
		"antrag":     func() { m["antrag"] = strings.Repeat("0", 64) },
		"schluessel": func() { m["schluessel"] = r.Key },
		"nonce":      func() { m["nonce"] = b64(make([]byte, 12)) },
		"chiffrat":   func() { m["chiffrat"] = b64(make([]byte, 40)) },
		"leer":       func() { m["chiffrat"] = "" },
		"nullpunkt":  func() { m["schluessel"] = b64(make([]byte, 32)) },
	} {
		m = nil
		json.Unmarshal(b, &m)
		change()
		x, _ := json.Marshal(m)
		if err := open(r, priv, x, now); err == nil {
			t.Errorf("verändert (%s) angenommen", name)
		}
	}
	// Der Anbieter las einen veränderten Antrag (anderer Schlüssel, andere Adresse).
	mod := strings.Replace(string(r.Bytes()), "frager.example", "boeser.example", 1)
	r2, err := ParseRequest([]byte(mod), now)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Mark() == r.Mark() {
		t.Error("Kennzeichen gleich trotz Änderung")
	}
	b2, _ := r2.Seal(from, secret)
	if err := open(r, priv, b2, now); !errors.Is(err, ErrMatch) {
		t.Errorf("Antwort auf veränderten Antrag: %v", err)
	}
	// Ein anderes Produkt kann nicht antworten.
	if _, err := r.Seal(Party{"fremd", "Fremd", "https://x.example", ""}, secret); !errors.Is(err, ErrMatch) {
		t.Errorf("fremdes Produkt: %v", err)
	}
}

func TestAntragLehntAb(t *testing.T) {
	r, _, _ := pair(t)
	if _, err := ParseRequest(r.Bytes(), now.Add(TTL)); !errors.Is(err, ErrExpired) {
		t.Errorf("abgelaufen: %v", err)
	}
	if _, err := ParseRequest(r.Bytes(), now.Add(-skew-time.Second)); !errors.Is(err, ErrFuture) {
		t.Errorf("Zukunft: %v", err)
	}
	for name, c := range map[string]struct {
		change func(m, von map[string]any)
		want   error
	}{
		"neuer Vertrag":        {func(m, _ map[string]any) { m["vertrag"] = 2; m["neu"] = 1 }, ErrVersion},
		"ohne Vertrag":         {func(m, _ map[string]any) { delete(m, "vertrag") }, ErrFormat},
		"unbekanntes Feld":     {func(m, _ map[string]any) { m["rechte"] = []string{"alles"} }, ErrFormat},
		"falscher Typ":         {func(m, _ map[string]any) { m["typ"] = "antwort" }, ErrFormat},
		"Kennung":              {func(m, _ map[string]any) { m["id"] = "../x" }, ErrFormat},
		"Art":                  {func(m, _ map[string]any) { m["art"] = "A B" }, ErrFormat},
		"kurzer Schlüssel":     {func(m, _ map[string]any) { m["schluessel"] = b64(make([]byte, 31)) }, ErrFormat},
		"zu lange gültig":      {func(m, _ map[string]any) { m["ablauf"] = now.Add(TTL + time.Second) }, ErrFormat},
		"Ablauf vor Anfang":    {func(m, _ map[string]any) { m["ablauf"] = now.Add(-time.Second) }, ErrFormat},
		"http":                 {func(_, v map[string]any) { v["adresse"] = "http://a.example" }, ErrFormat},
		"Konto in Adresse":     {func(_, v map[string]any) { v["adresse"] = "https://a:b@a.example" }, ErrFormat},
		"Abfrage in Adresse":   {func(_, v map[string]any) { v["adresse"] = "https://a.example?x=1" }, ErrFormat},
		"Anker in Adresse":     {func(_, v map[string]any) { v["adresse"] = "https://a.example#" }, ErrFormat},
		"Schrägstrich am Ende": {func(_, v map[string]any) { v["adresse"] = "https://a.example/" }, ErrFormat},
		"Steuerzeichen":        {func(_, v map[string]any) { v["name"] = "A\nB" }, ErrFormat},
		"Schreibrichtung":      {func(_, v map[string]any) { v["name"] = "A\u202eB" }, ErrFormat},
		"Wurzel ohne CA":       {func(_, v map[string]any) { v["wurzel"] = root(t, false) }, ErrFormat},
		"zwei Wurzeln":         {func(_, v map[string]any) { v["wurzel"] = root(t, true) + root(t, true) }, ErrFormat},
		"Wurzel Unsinn":        {func(_, v map[string]any) { v["wurzel"] = "x" }, ErrFormat},
	} {
		var m map[string]any
		json.Unmarshal(r.Bytes(), &m)
		c.change(m, m["von"].(map[string]any))
		b, _ := json.Marshal(m)
		if _, err := ParseRequest(b, now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{"leer": nil, "zwei Dokumente": append(r.Bytes(), r.Bytes()...), "zu groß": append(r.Bytes(), make([]byte, MaxSize)...), "kein UTF-8": {0xff}} {
		if _, err := ParseRequest(b, now); err == nil {
			t.Errorf("%s angenommen", name)
		}
	}
}

func TestGeheimnisGeprueft(t *testing.T) {
	r, _, from := pair(t)
	for name, s := range map[string]Secret{
		"Zeilenumbruch": {Value: "a\nb"}, "Mandant": {Tenant: "x"}, "Angabe": {Data: map[string]string{"a": "x\x00"}},
		"Name": {Data: map[string]string{"A-1": "x"}}, "lang": {Value: strings.Repeat("a", 501)},
	} {
		if _, err := r.Seal(from, s); err == nil {
			t.Errorf("%s angenommen", name)
		}
	}
}

func TestKarte(t *testing.T) {
	_, _, p := pair(t)
	b, err := NewCard(p)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCard(b)
	if err != nil || c.Party != p || TypeOf(b) != "karte" {
		t.Fatalf("%+v %v", c, err)
	}
}

func FuzzParse(f *testing.F) {
	r, priv, from := pair(f)
	a, _ := r.Seal(from, Secret{Value: "x"})
	f.Add(r.Bytes())
	f.Add(a)
	f.Fuzz(func(t *testing.T, b []byte) {
		TypeOf(b)
		if q, err := ParseRequest(b, now); err == nil {
			if string(q.Bytes()) != string(b) || q.From.Check() != nil {
				t.Fatal("Antrag nicht unverändert")
			}
		}
		if x, err := ParseAnswer(b); err == nil {
			if s, err := r.Open(priv, x, now); err == nil && s.Value != "x" {
				t.Fatal("fremdes Geheimnis")
			}
		}
	})
}
