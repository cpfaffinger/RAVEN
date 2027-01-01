# Speicher, Schritt 5: Ein Empfänger für alle – Umsetzungsplan

**Ziel:** Auch der RAVEN-Server nimmt Backups nur noch über den Empfänger an. Kein Quellserver hat danach noch einen dauerhaften Zugang mit Shell zu seinem Backup-Konto.

**Spec:** `docs/superpowers/specs/2027-01-01-storage-konzept-design.md`, Schritt 5.

**Aufbau:** Der RAVEN-Server wird zu einem weiteren Ort für Zugangstickets (`storage_tickets.target_id IS NULL`). Derselbe Empfänger und dasselbe Gegenstück `target_side.py` laufen dort unter dem Konto `backup_<server>`. Umgestellt wird je Server; der alte Schlüssel geht erst, wenn ein Lauf über den Empfänger vollständig angekommen ist.

## Festlegungen

- **Schalter je Server:** `clients.receiver` mit `shell` (Bestand), `trying` (Ticket, Shell-Schlüssel noch da), `only` (nur noch Empfänger). Neu angelegte und neu ausgelieferte Server starten mit `trying`: Die erste Anmeldung und das erste Backup laufen, bevor es einen Auftrag gibt, und nur ein Auftrag bringt ein Ticket. Bestehende stellt niemand automatisch um.
- **Übergang:** `shell` → `trying` per Knopf in den Einstellungen des Servers oder für alle auf einmal. `trying` → `only` macht RAVEN selbst nach dem ersten Lauf über den Empfänger, der vollständig ist. Zurück auf `shell` per Knopf; RAVEN trägt den gespeicherten Schlüssel wieder ein.
- **Nur der Schlüssel von RAVEN geht.** Er ist an `raven-client:<id>` erkennbar (früher `pulseone-client:<id>`). Andere Zeilen in `authorized_keys` bleiben, und die Serverseite nennt sie mit Fingerabdruck. Ein eigener Knopf entfernt sie. Der Text des entfernten Schlüssels steht danach in der Datenbank.
- **Ablauf beim Agenten:** Ziel der Policy per Ticket; geht das nicht, Ticket für den RAVEN-Server; die Shell nur, wenn der Auftrag sie nicht ausschließt (`"receiver"` fehlt oder ist `false`). In `trying` fällt er notfalls auf die Shell zurück, in `only` endet der Lauf mit klarem Grund.
- **Alter Agent:** Die Umstellung verlangt, dass der Agent `receiver` unter `features` meldet.
- **Prüfung und Marker:** RAVEN nimmt den Lauf in Besitz (`seal`, root), vergleicht ihn mit dem Manifest und schreibt `.backup-ok`. Danach kann ihn das Konto nicht mehr ändern.
- **Ein Ticket je Auftrag und Ort**, höchstens 24 Stunden.
- **Platz:** `space` des Empfängers; die Reserve `min_remote_free_bytes` gilt weiter.
- Läufe ohne Auftrag (Aufruf des Agenten von Hand ohne Portal) gehen mit `only` nicht mehr. Der Agent sagt dann, dass das Backup im Portal anzufordern ist.

## Aufgaben

1. **Empfänger und Gegenstück:** Das Ticket darf den Ordner nennen, in dem der Lauf liegt (`root`), weil Applikationen neben dem Home liegen. Ohne Angabe gilt der Ordner über `.raven`. Test: Lauf einer Applikation landet in ihrem Ordner, `..` und fremde Ordner bleiben zu.
2. **`portal/home_side.py`:** `ask(username, action, …)` startet `target_side.py` als das Konto; `grant`, `withdraw`, `close_shell`, `open_shell`, `foreign_keys`. Tests mit echtem SSH-Server.
3. **Inventar und API:** `/ticket` nimmt `place` (`target` oder `raven`), `settle` schließt beide Orte ab, `close_tickets` unverändert der Weg für verlorene Meldungen; Schema und Umstellung nach erstem vollständigen Lauf.
4. **Agent:** zweites Ticket, Platzprüfung, kein Rückfall auf die Shell mit `only`, Merkmal `receiver`.
5. **Oberfläche:** Abschnitt „Zugang“ auf der Serverseite, Knopf für alle unter Speicherziele beim RAVEN-Server, Onboarding und erneutes Deployment setzen auf `trying`.
6. **Doku:** README, Handbuch, `CLAUDE.md` und `AGENTS.md` nur, wenn sich dort etwas ändert.

## Worauf die Prüfung achtet

- Portal startet während eines Laufs neu: Der Agent schreibt weiter, RAVEN schließt später ab.
- Abgebrochener Lauf: kein Marker, `trying` bleibt, der Schlüssel bleibt.
- Lauf gleichzeitig mit dem Aufräumen und dem Kopieren: unvollständige Läufe rührt beides nicht an.
- Das Konto hat unter `.ssh` Links oder fremde Dateien: kein Zugriff als root darüber.
- Externes Ziel lehnt ab, danach RAVEN-Server: ein unbenutztes und ein benutztes Ticket, der Lauf zählt.

## Auslieferung

Erst ein kleiner Server auf `trying`, ein Backup anfordern, Übergang auf `only` und Inhalt prüfen. Dann die übrigen Server auf `trying`; die Nacht entscheidet je Server.
