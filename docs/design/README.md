# Gestaltung

OpenExclusa folgt dem Corporate Design der Produktfamilie von Garrulus IT: Farben, Schrift, Abstände und Radien nur
aus `web/src/tokens.css`. Hell und dunkel ab dem ersten Bildschirm; ein Zustand steht nie nur als Farbe da, sondern
immer mit Form und Wort (Kreis aktiv, Achteck gesperrt, Dreieck Hinweis, Ring deaktiviert, Raute geschützt).

## Marke

Bildzeichen „Person im Rahmen“ (Entwurf vom 30.11.2026): eine Person im Türrahmen auf der Schwelle, der Kopf ist der
weiße Blickpunkt der Familie, darunter zwei Stufen im Dreiklang (Cyan mit Deckkraft 1 / 0,55 / 0,25). Name: lateinisch
*exclusa*, der Ursprung des Worts „Schleuse“: kontrollierter Durchgang für Ein- und Austritte.

| Datei | Einsatz |
| --- | --- |
| `marke/zeichen.svg` | ab 32 px, auf hellem Grund |
| `marke/zeichen-negativ.svg` | ab 32 px, auf Nachtblau |
| `marke/zeichen-klein.svg` | unter 32 px (Seitenleiste): Kontur 3, eine Stufe |
| `marke/favicon.svg` | Browser-Tab, nachtblaue Kachel; auch in `web/public/`, daraus die PNG-Symbole |
| `marke/wortmarke-hell.svg`, `marke/wortmarke-dunkel.svg` | Wortmarke, **Open** fett |

Maße: Raster 64 × 64, Rahmen 38 × 50, Kontur 1,6 (klein 3). Schutzzone ein Viertel der Zeichenbreite. Mindestgröße
32 px, darunter die kleine Fassung. Farben: Nachtblau `#102238`, Cyan `#45c3e6` (7,8:1 auf Nachtblau), weißer Punkt.

**Noch offen:** Die Wortmarke steht als Text mit Ersatzschrift in der SVG; im Generator der Familie in Pfade (D-DIN)
wandeln. Bildsuche nach ähnlichen Marken (DPMAregister, TMview) ist ungeprüft.

## Anpassen an das Erscheinungsbild vor Ort

Geplant (Datenmodell beschlossen am 30.11.2026, noch nicht gebaut): eine Datei `erscheinungsbild.json` je
Installation oder Mandant mit Name, einer Markenfarbe, Leiste, Schrift, Siegel und Logo. Der Server leitet daraus die
Farben für hell und dunkel ab und lehnt ab, was die Kontrastziele verfehlt. Fest bleiben Zustandsfarben und -formen,
Favicon und die Fußzeile „OpenExclusa · Garrulus IT“. Bis dahin gilt: Name über Verwaltung › Benennungen.
