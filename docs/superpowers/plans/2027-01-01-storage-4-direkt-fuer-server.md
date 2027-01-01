# Direkt für Server – Umsetzungsplan (Schritt 4)

**Ziel:** Auch eine Server-Policy oder ein einzelner Server kann ein Speicherziel als Hauptziel haben. Der Agent schreibt dorthin direkt, und Aufbewahrung, Kopien, Checker und Explorer arbeiten mit Ständen, die nicht auf dem RAVEN-Server liegen.

**Spec:** `docs/superpowers/specs/2027-01-01-storage-konzept-design.md`

## Entscheidungen

- **Ein Verfahren statt zwei.** Das Inventar-Modul kann Stände verschieben, kopieren, ablaufen lassen und Tickets schließen, bisher nur für Applikationen. Es bekommt dafür einen allgemeinen **Inhaber**: Applikation oder Server, mit Kennung, Hauptziel, Aufbewahrung und Kopien. Kein zweites Verfahren für Server.
- **Zuständigkeit ist eindeutig:** Hauptziel RAVEN-Server → wie bisher (Agent, rsync-Kopien mit Hardlink-Basis, Cleanup des Checkers). Hauptziel außerhalb → Inventar-Modul. Nie beide für denselben Server.
- **Neue Spalten:** `backup_policies.target_id`, `backup_policies.direct`, `clients.target_override` (leer = Policy, 0 = RAVEN-Server, sonst Ziel), `storage_tickets.command_id`.
- **Umstellen auf ein Ziel:** Was noch auf dem RAVEN-Server liegt, zieht um, wie bei Applikationen. **Zurückstellen:** Die Stände am früheren Ziel bleiben liegen und lassen sich auf dessen Seite löschen.
- **Ohne Ticket** schreibt der Agent in sein Home, RAVEN verschiebt den Stand danach.
- **Checker:** Für Server mit Hauptziel außerhalb kommt das Alter aus dem Inventar. Das Home wird für sie weder bewertet noch aufgeräumt.
- **Explorer:** Stände außerhalb werden am Ziel gelistet und einzeln heruntergeladen, ohne sie vorher ganz zu holen.
- **„Current Sync“ entfällt** samt Auswahl in der Oberfläche. Eine Policy, die ihn noch verwendet, wird beim Start auf Archiv umgestellt.
- **Warnung** bei Hauptziel außerhalb ohne Kopie, wie bei Applikationen.
- Standard bleibt der RAVEN-Server. Keine bestehende Policy wird umgestellt.

## Aufgaben

1. Inventar-Modul auf Inhaber umstellen; bestehende Tests bleiben unverändert grün.
2. Schema, Server als Inhaber, Ausschluss aus den rsync-Kopien und dem lokalen Cleanup.
3. Ticket und Abschluss für Server-Läufe, Agent, „Current Sync“ entfernen.
4. Checker, Übersicht, Server-Seite, Explorer.
5. Oberfläche der Ablage (Policy und Server), Doku, Ausliefern, Probelauf mit einem kleinen Server auf ein geprüftes Ziel, danach zurückstellen.

## Worauf die Durchsicht achtet

- Nach dem Umstellen gibt es zu jedem Zeitpunkt einen vollständigen Stand.
- Kein Stand eines Servers wird von zwei Verfahren angefasst.
- Ein Ziel, das nicht antwortet, führt nie zum Löschen anderswo.
