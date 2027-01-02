# Server und Sicherung trennen

Stand: 02.01.2027. Status: Variante B freigegeben.

## Worum es geht

Ein Server ist in RAVEN heute zugleich sein eigenes Backup. Wer einen Server aufnimmt, muss sofort eine Policy wählen, und die Seite eines Servers mischt Zeitplan und Ablage mit Hostname, Agent und Protokollierung.

| Heute | Server-Backup | Applikations-Backup |
| --- | --- | --- |
| Eigener Eintrag | nein, steckt im Server | ja |
| Ohne Backup möglich | nein, nur über eine leere Policy | ja |
| Pausieren | nein | ja, als Haken in den Einstellungen |
| Liste | Startseite „Server“ | eigene Seite „Applikationen“ |

**Ziel:** Ein Server ist ein Server. Eine Sicherung ist etwas, das er bekommt.

**Nicht-Ziele:** Die beiden Arten von Policies bleiben getrennt. Der Agent, die Ordner der Backups, die API und die Zugangstickets ändern sich nicht.

**Darf nicht passieren:** Ein Server verliert beim Umbau seine Sicherung, ihren Zeitplan oder ihr Ziel. Vorhandene Backups werden gelöscht. Eine Nacht fällt aus. Eine fehlende Sicherung bleibt unbemerkt, weil niemand mehr sieht, dass es sie nicht gibt.

## Geprüfte Wege

| Weg | Was sich ändert | Bewertung |
| --- | --- | --- |
| A: nur die Oberfläche | getrennte Reiter, Modell bleibt | Ein Server ohne Backup und das Pausieren gehen weiterhin nicht |
| **B: eigene Sicherung** | Server-Backup wird ein eigener Eintrag wie eine Applikation | **gewählt** |
| C: eine Art für alles | nur noch eine Art Policy, der Umfang steht in der Sicherung | großer Umbau von Policies, Agent und Checker; lässt sich auf B aufbauen |

## Das Modell

```
Server                      Sicherungen
  web3    Agent aktuell       web3        Ganzer Server   Standard Backup
  web1    Agent aktuell       Shop        Applikation     Dreimal täglich
  neu1    keine Sicherung     Verein      Applikation     Dreimal täglich
```

- **Server:** Kurzname, Hostname, Zielkonto, Agent, Zugang zum RAVEN-Server und Protokollierung.
- **Sicherung „Ganzer Server“:** Policy, eigenes Hauptziel, aktiv oder pausiert. Höchstens eine je Server. Für alles Zusätzliche gibt es Applikationen.
- **Sicherung „Applikation“:** unverändert.

Die neue Tabelle `server_backups` hat den Server als Schlüssel, damit kann es keine zweite geben. Policy, abweichendes Hauptziel und der letzte Fehler beim Aufräumen ziehen aus `clients` dorthin um, die alten Spalten entfallen. Es gibt also immer nur eine Stelle, an der etwas steht. Was der Agent meldet (letzter Lauf, letzter Erfolg, Aufträge, Protokolle), bleibt beim Server.

### Zustände

| Zustand | Zeitplan | Alarm bei veraltetem Backup | Aufräumen | „Jetzt sichern“ |
| --- | --- | --- | --- | --- |
| aktiv | ja | ja | nach Policy | ja |
| pausiert | nein | nein | nach Policy, die Mindestzahl bleibt | ja |
| keine Sicherung | nein | nein | nein, vorhandene Stände bleiben liegen | nein |

- **Pausieren** nimmt einen noch wartenden geplanten Auftrag zurück. Ein laufendes Backup wird zu Ende geführt.
- **Fortsetzen** holt einen verpassten Termin sofort nach.
- **Entfernen** geht nur, wenn gerade nichts läuft. Die vorhandenen Backups bleiben, wie beim Entfernen einer Applikation.
- **Schonfrist:** Nach dem Anlegen und Fortsetzen alarmiert der Checker erst, wenn die Frist der Policy einmal verstrichen ist. Sonst meldet er einen Server, dessen erstes Backup gerade läuft.

## Oberfläche

Die Navigation im Bereich **Sicherung** heißt danach: Sicherungen, Server, Policies, Speicherziele, Backup Explorer.

- **Sicherungen** ist die Startseite. Sie führt beide Arten in einer Liste, mit Zustand, letztem Backup, 14-Tage-Verlauf, Ablage und Policy. Filter: Handlungsbedarf, Fehler, Überfällig, Pausiert, Ganze Server, Applikationen.
- **Server** zeigt Agent, letzten Kontakt und die Sicherungen je Server. Ein Server ohne Sicherung ist als solcher sichtbar und lässt sich filtern.
- **Seite eines Servers:** Zustand des Agenten und die Liste seiner Sicherungen. In den Einstellungen Hostname, Zugang, Protokollierung, Ausliefern, Entfernen.
- **Seite „Ganzer Server“:** Übersicht, Verlauf und Einstellungen wie bei einer Applikation, mit „Backup anfordern“ und „Pausieren“.
- **Policies** hat zwei Reiter, für ganze Server und für Applikationen.
- **API-Tokens** bekommen eine eigene Seite unter Einstellungen. Die Seite „Applikationen“ entfällt, alte Adressen führen zum neuen Ort.

Meldet ein Agent sich nicht, steht das auf beiden Seiten: Ohne Agent gibt es auch keine Sicherung.

## Aufnahme

1. Server anlegen: Name, Hostname, Protokollierung. Keine Policy.
2. Agent ausliefern.
3. Auf Wunsch eine Sicherung anlegen. Die Seite des Servers bietet das an, solange er keine hat.

Die Sicherung darf auch vor dem Agenten angelegt werden. Ihr erstes Backup startet, sobald er sich meldet.

Konten, die RAVEN beim Start im Dateisystem findet und noch nicht kennt, bekommen wie bisher die Standard-Policy. Dort liegen ja schon Backups.

## Agent ohne Sicherung

Er fragt weiter jede Minute nach, bekommt Applikations-Aufträge, neue Skripte und Konfigurationen. Seine Konfiguration enthält dann keine Ordner und keine Datenbanken. Nach dem Ausliefern startet kein erstes Backup, auch wenn es angehakt war.

## Umstellung

Beim ersten Start legt RAVEN für jeden Server eine aktive Sicherung mit seiner heutigen Policy und seinem heutigen Hauptziel an und entfernt dann die alten Spalten, beides in einer Transaktion. Die Konfiguration der Agenten ändert sich dadurch nicht.

Der Rückweg ist der von `deploy.sh`: Code und Datenbank gehen gemeinsam auf den Stand vor dem Ausrollen zurück.

Geprüft wird danach auf Produktion: gleiche Zahl von Sicherungen wie Servern, je Server dieselbe Policy, dasselbe Ziel und derselbe nächste Termin wie vorher.
