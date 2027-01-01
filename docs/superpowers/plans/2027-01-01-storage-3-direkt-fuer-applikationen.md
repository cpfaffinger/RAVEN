# Direkt für Applikationen – Umsetzungsplan (Schritt 3)

**Ziel:** Ein Agent schreibt das Backup einer Applikation ohne Umweg über den RAVEN-Server an ein Speicherziel, mit einem Zugangsticket, das nur für diesen einen Lauf gilt.

**Spec:** `docs/superpowers/specs/2027-01-01-storage-konzept-design.md`, Abschnitt „Direkt vom Agenten zum Ziel“.

## Entscheidungen

- **Empfänger:** ein Python-3-Skript (`portal/receive.py`), am Ziel `<ordner>/.raven/receive`. Kein Shell-Skript, weil nur so Pfade ohne Umweg über Links geöffnet werden können (`O_NOFOLLOW`, Verzeichnis-Deskriptoren). Ein Ziel braucht dafür Shell, `python3` und `zstd`.
- **Aufträge:** `put <pfad> [<bytes>]`, `remove <pfad>`, `space`. Ist die Größe angegeben, muss sie stimmen; sonst sichert `zstd -t` gegen eine abgeschnittene Übertragung. Antwort auf `put`: Prüfsumme und Größe.
- **Auftrag bleibt rückwärtskompatibel:** Er nennt immer den Ordner auf dem RAVEN-Server und zusätzlich, ob direkt möglich ist. Bekommt der Agent kein Ticket, schreibt er wie bisher auf den RAVEN-Server, das Auslagern läuft danach wie gewohnt.
- **Abschluss vor der Erfolgsmeldung:** Der Agent bittet das Portal um den Abschluss (`/seal`). RAVEN entzieht das Ticket, vergleicht Dateien und Größen mit dem Manifest und schreibt `.backup-ok`. Erst danach meldet der Agent Erfolg und schickt die Mail.
- **Nachholen:** Die stündliche Aufräumroutine schließt jedes Ticket, dessen Lauf vorbei oder abgelaufen ist. Liegt ein passendes Manifest da, gilt das Backup als erfolgreich, sonst wird der Ordner nach 48 Stunden entfernt.
- **Ticket gilt 24 Stunden,** wird aber am Ende des Laufs sofort entzogen.
- **Zugang als `root`:** kein direktes Schreiben, die Seite nennt den Grund.
- **Schalter:** je Applikations-Policy „Direkt schreiben, wenn das Ziel es kann“. Bestehende Policies starten ohne.
- **Nachweis:** „Verbindung prüfen“ stellt ein echtes Ticket aus, schreibt damit, versucht Verbotenes, entzieht es und hält das Ergebnis am Ziel fest. Ohne bestandene Prüfung gibt es kein Ticket.

## Aufgaben

1. **Empfänger** `portal/receive.py`, Test `tests/test_receive.py`: schreiben, abgeschnitten, falsche Größe, `..`, absolut, Link im Pfad, `.backup-ok`, fremder Lauf, kein Ticket, abgelaufen, entzogen während der Übertragung, Platzgrenze.
2. **Tickets** `portal/tickets.py`, Tabelle `storage_tickets`, Spalten `storage_targets.direct_status/direct_checked_at`, `application_policies.direct`; `issue`, `withdraw`, `seal`, `check`, `close_overdue`. Test gegen einen echten `sshd`, wo vorhanden, sonst gegen `sh`: fremde Zeilen in `authorized_keys2` bleiben, `authorized_keys` bleibt unberührt, Empfänger wird bei falscher Prüfsumme ersetzt.
3. **Agent:** Schreibschicht (`put`, `remove`, `space`) statt verstreuter SSH-Aufrufe, Größen zählt er selbst; Ticket holen, abschließen, zurückfallen.
4. **Portal-Routen und Oberfläche:** `/api/agent/applications/runs/<id>/ticket` und `/seal`, Schalter in der Ablage, Anzeige „Direkt“ am Ziel, Weg eines Laufs im Verlauf.
5. **Ausliefern:** Agent zuerst auf einem Server ohne direkte Ablage (muss sich verhalten wie vorher), dann Prüfung an Box 3, dann danceplus.

## Worauf die Durchsicht achtet

- Ein Quellserver darf mit einem Ticket nichts lesen, nichts Fremdes löschen und nach dem Entzug nichts mehr schreiben.
- Fällt das Portal oder das Ziel aus, gibt es trotzdem ein Backup oder eine klare Fehlermeldung.
- Ein alter Agent mit neuem Portal und umgekehrt sichern weiter.
