# Sicherheit bei OpenExclusa

## Schwachstellen melden

Bitte melde Sicherheitslücken **nicht** über öffentliche Issues, sondern vertraulich an den Hersteller:

- Meldeweg: **security@garrulus.de** (Quelle im Programm: `internal/version/sicherheitskontakt.txt`).

Hilfreich sind: betroffene Version (Fußzeile der Oberfläche oder `openexclusa -version`), Komponente (Server,
Oberfläche, Paket), Schritte zum Nachstellen, eingeschätzte Auswirkung. Bitte keine echten Zugangsdaten oder
personenbezogenen Daten mitschicken.

## Was wir zusagen

| Schritt | Frist |
| --- | --- |
| Eingangsbestätigung | 3 Werktage |
| Erste Bewertung mit Schwere | 10 Werktage |
| Korrektur für kritische Lücken | angestrebt 14 Tage |
| Korrektur für hohe Lücken | angestrebt 30 Tage |
| Veröffentlichung | nach Verfügbarkeit der Korrektur, abgestimmt mit der meldenden Person (koordinierte Offenlegung, höchstens 90 Tage nach Eingang) |

Wer meldet, wird auf Wunsch in den Release-Notizen genannt. Gutgläubige Sicherheitsforschung im Rahmen dieser Regeln
verfolgen wir nicht rechtlich; Tests nur an eigenen Installationen.

## Unterstützte Versionen

Sicherheitsupdates gibt es für die jeweils neueste Version der Reihe 1.x; ältere Versionen bitte aktualisieren.
Sobald der Cyber Resilience Act für OpenExclusa gilt, sind es mindestens fünf Jahre kostenlose Sicherheitsupdates ab dem
Inverkehrbringen (Art. 13 Abs. 8 CRA). Der Bau ist reproduzierbar; Prüfsummen stehen in `SHA256SUMS`.

## Meldepflichten (Cyber Resilience Act)

Aktiv ausgenutzte Schwachstellen und schwerwiegende Sicherheitsvorfälle meldet der Hersteller, soweit der CRA für das
Produkt gilt, über die Meldeplattform der ENISA in den gesetzlichen Fristen und informiert die Betreiber.

## Weiteres

- Grundsätze: Der Mandant ergibt sich aus der Anmeldung, nie aus der Anfrage; Mandantentrennung in der Anwendung
  und per Row-Level Security; fremde Eingaben (gescannte Codes, Dateien, Antworten von Verzeichnissen) sind Daten,
  nie Code; strikte Content-Security-Policy.
