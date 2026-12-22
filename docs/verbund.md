# Verbund: Antrag und Antwort (Vertrag 1)

Zwei Programme verbinden sich, ohne dass jemand eine Adresse oder einen Schlüssel abtippt. Diese Datei, das Paket
`internal/verbund` und die Prüfvektoren (`internal/verbund/testdata/vektoren.json`) sind in allen Repositories, die den
Verbund sprechen, wortgleich. Welche Verbindungen ein Programm anbietet, steht in seiner eigenen Dokumentation.

## Ablauf

1. Das Programm, das etwas möchte (**Antragsteller**), schreibt einen **Antrag**: wer es ist, was es möchte, ein
   öffentlicher Schlüssel nur für diesen Antrag. Im Antrag steht nichts Geheimes.
2. Der Antrag kommt zum anderen Programm (**Anbieter**) über den Befehl `verbund` auf dem Server oder als Datei über die
   angemeldete Oberfläche. Einen Endpunkt ohne Anmeldung gibt es dafür nicht. Dort ist er nur ein **Vorschlag**.
3. Ein Admin des Anbieters wählt den Mandanten, kreuzt Schreibrechte und Personenabfragen einzeln an und bestätigt mit
   einem frischen Code. Erst jetzt entsteht der Schlüssel.
4. Die **Antwort** mit dem Schlüssel ist für den Antragsteller verschlüsselt. Wer sie trägt, kann sie nicht lesen.
5. Auch beim Antragsteller wählt ein Admin den Mandanten und bestätigt mit einem frischen Code. Danach stellt das
   Programm die Verbindung her. Bestätigung und Antwort dürfen in beliebiger Reihenfolge kommen.

Vor dem Bestätigen vergleichen beide Seiten das **Kennzeichen** des Antrags (fünfmal vier Zeichen). Ist es gleich, liegt
in beiden Programmen derselbe Antrag.

## Regeln

- **Rechte stehen je Art fest im Code** des Anbieters. Ein Antrag nennt nur die Art und kann keine Rechte verlangen;
  unbekannte Felder machen ihn ungültig.
- **24 Stunden gültig, einmal verwendbar.** Danach ist ein neuer Antrag nötig.
- **Der Mandant wird immer gewählt**, nie aus einem Namen im Antrag abgeleitet.
- **Untermandanten:** Admins eines Untermandanten bestätigen nur, was der Betreiber für genau ihren Mandanten
  freigegeben hat.
- **Netzfreigabe:** Ruft ein Programm das andere auf, bestätigt der Betreiber die Adresse eigens.
- **Trennen** nimmt Schlüssel, Kopplung oder Verweise auf dieser Seite sofort zurück. Die andere Seite trennt für sich.
- **Alles steht im Audit-Log**: Vorschlag, Freigabe, Antwort, Bestätigung, Verbindung, Ablehnung, Trennung. Schlüssel
  stehen dort nie.
- Verbindungen lassen sich weiter auch ganz von Hand einrichten.
- Fällt ein Programm aus, arbeiten die anderen weiter und zeigen „unbekannt“.

## Format

JSON in UTF-8, höchstens 64 KiB, keine doppelten und keine unbekannten Felder. `vertrag` ist `1`.

| Feld im Antrag | Inhalt |
| --- | --- |
| `typ` | `antrag` |
| `id` | 16 zufällige Bytes, base64url (22 Zeichen) |
| `art` | Art der Verbindung |
| `von` | `produkt`, `name`, `adresse` (https), `wurzel` (PEM, nur bei eigener Zertifikats-Wurzel) |
| `an` | Programm, das antworten soll |
| `schluessel` | öffentlicher X25519-Schlüssel nur für diesen Antrag, base64 |
| `erstellt`, `ablauf` | Zeiten nach RFC 3339, höchstens 24 Stunden auseinander |

| Feld in der Antwort | Inhalt |
| --- | --- |
| `typ` | `antwort` |
| `id`, `art` | wie im Antrag |
| `von` | der Anbieter, wie oben |
| `antrag` | SHA-256 über die Bytes des Antrags, hexadezimal |
| `schluessel` | öffentlicher X25519-Schlüssel nur für diese Antwort, base64 |
| `nonce`, `chiffrat` | AES-256-GCM, base64 |

Verschlüsselt ist ein JSON-Objekt mit `geheimnis` (leer bei reinen Verweisen), `mandant` (Kennung beim Anbieter, wenn der
Antragsteller sie braucht) und `angaben` (kurze Texte je Art).

- Schlüssel: X25519 zwischen Antwort- und Antragsschlüssel, dann HKDF-SHA256 mit beiden öffentlichen Schlüsseln als Salz
  (erst Antwort, dann Antrag) und `garrulus-verbund v1 aes-256-gcm` als Info, 32 Bytes.
- Zusätzlich geschützte Daten: alle offenen Felder der Antwort. Wer eine Adresse, eine Wurzel oder den Hash ändert, macht
  die Antwort unlesbar.
- Der private Schlüssel des Antrags liegt verschlüsselt in der Datenbank des Antragstellers und wird gelöscht, sobald die
  Verbindung steht oder abgelehnt ist; der eines abgelaufenen Antrags spätestens beim nächsten Antrag.

Eine **Karte** (`typ` = `karte`) nennt nur Programm, Adresse und Wurzel. Mit ihr weiß der Antragsteller schon beim Antrag,
von wo die Antwort kommen muss.

## Befehl

Auf dem Server bzw. mit `docker compose exec -T <dienst> <programm> verbund …`:

| Befehl | Wirkung |
| --- | --- |
| `karte` | eigene Karte ausgeben |
| `stand` | Karte, mögliche Verbindungen und Einträge als JSON, ohne Geheimnisse |
| `antrag -art <art> -karte` | Antrag stellen; die Karte des anderen Programms kommt über die Standardeingabe |
| `antrag -art <art> -an <programm>` | Antrag stellen, ohne dessen Adresse schon zu kennen |
| `annehmen` | Antrag eines anderen Programms als Vorschlag ablegen (Standardeingabe) |
| `antwort -id <id>` | verschlüsselte Antwort ausgeben, sobald bestätigt |
| `zustellen` | Antwort eines anderen Programms ablegen (Standardeingabe) |
| `pruefen -id <id>` | Verbindung prüfen |

Bestätigen, ablehnen und trennen kann der Befehl nicht; das geht nur angemeldet in der Oberfläche, **Verwaltung ›
Verbund**. `antrag -karte` und `annehmen` dürfen wiederholt werden, ohne dass ein zweiter Eintrag entsteht.

## Grenzen

- Der Vertrag schützt den Schlüssel auf dem Weg. Wer root auf einem der beiden Server ist, kann diesen Server ohnehin
  lesen.
- Eine Antwort beweist nicht, wer sie geschrieben hat. Deshalb zeigt der Antragsteller vor dem Bestätigen Adresse und
  Kennzeichen; mit Karte muss die Antwort genau von dort kommen.
- Die Uhren beider Server dürfen höchstens wenige Minuten auseinandergehen.
