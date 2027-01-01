# Speicherkonzept: ein Ort für alle Ziele

Stand: 01.01.2027. Status: Entwurf. Schritt 0 (Probe) ist erledigt, gebaut ist noch nichts.

## Worum es geht

RAVEN ist in drei Schritten gewachsen, und jeder Schritt brachte seine eigene Ablage mit:

| Heute | Server-Backups | Spiegelserver | Applikations-Backups |
| --- | --- | --- | --- |
| Ziel festgelegt in | nirgends, immer `/home` | `mirror_targets` | `storage_targets` |
| Was wohin geht | fest | alles auf jeden Spiegel | je Policy oder Applikation |
| Übertragung | Agent per SSH | eigener rsync-Worker | rclone oder rsync |
| Wissen, was wo liegt | Ordner durchsuchen | keines, nur Laufprotokoll | Inventar |
| Aufbewahrung | Cleanup im Checker | `--delete` oder `find` am Ziel | über das Inventar |
| Kontingent, Hostschlüssel, Zugang | entfällt | eigene Felder | eigene Felder |

Derselbe Server müsste heute zweimal angelegt werden, wenn er Spiegel und Speicherziel sein soll.

**Ziel:** Speicherziele werden einmal zentral angelegt. Server-Backups, Applikations-Backups und Kopien wählen nur noch daraus aus. Wo es geht, schreibt der Agent direkt ans Ziel.

**Nicht-Ziele:** Snapshots bei Providern bleiben eigenständig, sie legen keine Dateien an einem Ziel ab. Verschlüsselung der Backups, Deduplizierung und ein Umstieg auf restic oder borg gehören nicht dazu.

**Darf nicht passieren:** Ein gekaperter Quellserver kann fremde Backups lesen oder löschen. Bestehende Kopien müssen neu übertragen werden. Während des Umbaus gibt es eine Nacht ohne Backup.

## Das Modell

Es gibt vier Begriffe, überall dieselben.

1. **Speicherziel:** ein Ort mit Zugang, Ordner, Kontingent und Bandbreite. Der RAVEN-Server ist selbst eines, fest eingebaut und nicht löschbar.
2. **Ablage:** steht in der Policy, für Server und Applikationen gleich. Ein Hauptziel, dazu beliebig viele Kopien.
3. **Inventar:** eine Liste aller Backups mit Ort und Zustand. Checker, Aufbewahrung, Explorer und Kopien lesen nur noch dort.
4. **Zugangsticket:** die befristete Erlaubnis für einen Agenten, genau ein Backup an ein Ziel zu schreiben.

Jede Kopie hat zwei eigene Einstellungen:

- **Rhythmus:** nach jedem Backup oder alle n Tage
- **Behalten:** wie am Hauptziel, nur den neuesten Stand oder eigene Tage mit Mindestzahl

Die heutigen Spiegel gehen darin auf: „Kopie, alle 13 Tage, nur neuester Stand“. Die Seite **Spiegelserver** entfällt, **Speicherziele** kommt in die Hauptnavigation.

```
Policy „Standard Backup“                         Speicherziel „Box A“
  Hauptziel   [RAVEN-Server      v]                Zugang     SFTP, Schlüssel hinterlegt
  Kopien                                           Direkt     ja, geprüft
    Spiegel 1  nach jedem Backup  nur neuester     Belegt     120 von 500 GB
    Box A      alle 13 Tage       nur neuester     Genutzt von
    + Kopie hinzufügen                               Standard Backup      Kopie
  Weg         direkt, sonst über RAVEN               Applikation „Shop“   Hauptziel
```

Ein einzelner Server oder eine Applikation kann beim Hauptziel von der Policy abweichen, wie heute schon bei Applikationen.

Liegt das Hauptziel außerhalb und gibt es keine Kopie, warnt die Oberfläche: Dann existiert nur ein einziger Stand.

## Direkt vom Agenten zum Ziel

### Warum Adresse, Benutzer und Schlüssel nicht reichen

Technisch genügen sie. Aber alle Backups eines Ziels liegen unter demselben Konto. Ein Agent mit normalem Zugang könnte dort die Backups aller anderen Server lesen und löschen. Er könnte außerdem in den wenigen Minuten einen eigenen Schlüssel eintragen. Dann bringt es nichts mehr, den temporären wieder zu entfernen.

Der Schlüssel muss deshalb nicht nur befristet, sondern auch auf eine einzige Tätigkeit beschränkt sein.

### Das Zugangsticket

1. Der Agent holt sich wie bisher seinen Auftrag und erfährt das Ziel.
2. Er erzeugt für diesen Lauf ein Schlüsselpaar und schickt **nur den öffentlichen Teil** an das Portal. Der private Teil verlässt den Server nie.
3. RAVEN meldet sich mit seinem eigenen Zugang am Ziel an und trägt den Schlüssel ein:

   ```
   restrict,expiry-time="202701020600Z",command="<ordner>/.raven/receive <ticket>" ssh-ed25519 AAAA… raven-ticket:<ticket>
   ```

4. Der Agent bekommt Adresse, Port, Benutzer, Hostschlüssel und Ablaufzeit und schreibt direkt.
5. Am Ende meldet er den Lauf. RAVEN entzieht das Ticket, liest das Ziel, vergleicht Dateien und Größen und setzt **selbst** die Abschlussmarkierung `.backup-ok`.

Der Eintrag kommt in `.ssh/authorized_keys2`. OpenSSH liest diese Datei standardmäßig mit. Den festen Zugang in `authorized_keys` fasst RAVEN nie an, ein Fehler kann uns also nicht aussperren. Liest ein Ziel die Datei nicht, gilt es als nicht direkt nutzbar.

### Der Empfänger

`receive` ist ein kleines Skript, das RAVEN am Ziel ablegt und vor jedem Ticket per Prüfsumme kontrolliert. Es kennt nur diese Aufträge, immer bezogen auf den einen Laufordner des Tickets:

| Auftrag | Wirkung |
| --- | --- |
| `put <pfad>` | Eingabe nach `.partial` schreiben, mit `zstd -t` prüfen, Prüfsumme und Größe zurückgeben, umbenennen |
| `remove <pfad>` | einen eigenen Teil dieses Laufs verwerfen, für Wiederholungen |
| `space` | freien Platz und Rest des Kontingents nennen |

Lesen, Auflisten, andere Ordner, absolute Pfade, `..`, Links und die Abschlussmarkierung sind ausgeschlossen. Ohne gültige Ticketdatei am Ziel lehnt `receive` alles ab. Das ist das zweite Schloss: `expiry-time` prüft SSH nur bei der Anmeldung, eine offene Verbindung liefe sonst weiter.

### Wenn etwas ausfällt

| Fall | Verhalten |
| --- | --- |
| Ziel beim Start nicht erreichbar | Backup geht auf den RAVEN-Server und wird später ausgelagert, wie heute bei Applikationen |
| Abbruch mitten im Lauf | kein `.backup-ok`, der Rest wird nach 48 Stunden entfernt |
| Portal fällt während des Laufs aus | Agent schreibt zu Ende und meldet nach; spätestens der Re-Index findet das Manifest und schließt ab |
| RAVEN kann den Schlüssel nicht entfernen | er läuft von selbst ab; RAVEN räumt beim nächsten Kontakt nach |
| Quellserver gekapert | kann nur den eigenen, noch offenen Lauf verderben; alte Stände und andere Server sind unerreichbar |

Der letzte Punkt ist besser als heute: Bisher hat jeder Quellserver dauerhaft eine Shell in seinem Backup-Konto und könnte dort seine eigenen Stände löschen.

### Welche Ziele das können

| Ziel | Direkt | Wie |
| --- | --- | --- |
| SSH mit Shell | ja | Zugangsticket |
| S3 | später möglich | vom Portal signierte Upload-Adressen, ganz ohne Schlüssel |
| SFTP ohne Shell | nein | über den RAVEN-Server, weil sich der Zugang nicht einschränken lässt |

Meldet sich RAVEN an einem Ziel als `root` an, empfiehlt sich vorher ein eigenes Konto nur für Backups. Sonst schreibt auch der Empfänger als `root`.

**Verbindung prüfen** testet das mit einem echten Ticket und zeigt das Ergebnis am Ziel an. Die Policy bietet „direkt“ nur an, wenn es geht.

## Kopien

Der Agent schreibt immer nur an **ein** Ziel. Kopien macht RAVEN, sonst müsste der Quellserver alles mehrfach hochladen und das langsamste Ziel bestimmte die Dauer.

- **Hauptziel RAVEN-Server:** Das heutige Verfahren der Spiegel bleibt. RAVEN legt am Ziel den vorigen Stand als Hardlink-Basis an und rsync überträgt nur die Unterschiede. Das spart bei uns rund drei Viertel der Datenmenge und darf beim Umbau nicht verloren gehen.
- **Hauptziel außerhalb:** Zuerst läuft die Kopie über den RAVEN-Server wie heute. Später kann ein Ziel mit demselben Zugangsticket direkt an ein anderes liefern.

Die Schutzregeln der Spiegel gelten weiter, jetzt am Inventar: Fehlt am Hauptziel plötzlich etwas, wird an den Kopien nichts gelöscht. Nur ein Ziel, das geantwortet hat, darf einen Stand als verschwunden melden.

## Ordner und Daten

Jedes Ziel bekommt denselben Aufbau, den `/home` heute schon hat:

```
<ordner>/backup_<server>/<lauf-id>/…
<ordner>/app-backups/<kennung>/<lauf-id>/…
<ordner>/.raven/receive, tickets/
```

Server-Stände auf dem RAVEN-Server und auf allen Spiegeln liegen damit schon richtig. Nur Applikations-Stände auf Speicherzielen ziehen per Umbenennen in den Unterordner um.

| Tabelle | Herkunft |
| --- | --- |
| `storage_targets` | bleibt; dazu der eingebaute RAVEN-Server und „direkt möglich“; übernimmt `mirror_targets` |
| `policy_storage` | neu: Policy (Server oder Applikation), Ziel, Rolle, Rhythmus, Behalten; ersetzt `application_policy_copies` und `target_id` |
| `backups` | `application_backups`, erweitert um Server-Läufe |
| `storage_jobs` | `mirror_runs`, erweitert um Auslagern, Löschen und Re-Index |
| `storage_tickets` | neu: Ziel, Server, Lauf, Fingerabdruck, Ablauf, Zustand |

Beim Agenten ersetzt eine Schreibschicht mit `put`, `remove` und `space` die heute verstreuten SSH-Aufrufe. Was er am Ziel abfragt (`du`, `stat`, `find`), zählt er künftig selbst beim Schreiben.

Der Modus „Current Sync“ passt nicht dazu, weil er am Ziel lesen und löschen muss. Keine Policy bei uns nutzt ihn. Vorschlag: entfernen.

## Geprüfte Varianten

| Variante | Vorteil | Nachteil |
| --- | --- | --- |
| **A. Nur zusammenlegen:** zentrale Ziele, alles läuft weiter über RAVEN | kleinster Umbau | RAVEN bleibt Nadelöhr und einziger Eingang |
| **B. Zusammenlegen und direkt per Zugangsticket (Empfehlung)** | erfüllt beides; jedes Ziel und jede Policy einzeln umstellbar | Empfänger-Skript und Tickets kommen als neue Teile dazu |
| **C. Fertiges Werkzeug (restic, borg)** auf jedem Server | Deduplizierung und Verschlüsselung inklusive | Dauerhafte Zugangsdaten auf jedem Server, anderes Format, Explorer, Checker und Wiederherstellung neu |

## Reihenfolge

Jeder Schritt ist für sich nutzbar, wird einzeln ausgeliefert und lässt sich zurücknehmen.

| Schritt | Ergebnis | Risiko |
| --- | --- | --- |
| 0. Probe (erledigt) | ein Ticket an einem Ziel mit Testordner: Ablauf, Beschränkung, kein Aussperren, Tempo | gering |
| 1. Zentrale Ziele | eine Seite **Speicherziele**, Spiegel-Zugänge übernommen, Verhalten unverändert | mittel |
| 2. Ablage in der Policy | gemeinsames Inventar, Kopien ersetzen den Spiegel-Worker, Seite **Spiegelserver** entfällt | hoch |
| 3. Direkt für Applikationen | erster echter Einsatz mit kleinen Datenmengen | mittel |
| 4. Direkt für Server | Checker, Aufbewahrung und Explorer arbeiten auch mit Ständen außerhalb | hoch |
| 5. Ein Weg für alle | auch der RAVEN-Server nimmt nur noch über den Empfänger an, die Shell der Quellserver entfällt | hoch |

In Schritt 2 laufen Spiegel-Worker und neue Kopien nie gleichzeitig auf dasselbe Ziel. Vorher wird der Bestand der Spiegel nur eingelesen und mit dem RAVEN-Server verglichen. Erst wenn beides übereinstimmt, wird umgeschaltet.

## Ergebnis der Probe

Am 01.01.2027 an einem Ziel mit Shell, mit Wegwerf-Empfänger, Testordner und drei befristeten Schlüsseln. Alles ist wieder entfernt, der feste Zugang blieb unverändert.

| Geprüft | Ergebnis |
| --- | --- |
| Schlüssel in `authorized_keys2` | wird angenommen |
| Schreiben in den eigenen Lauf | geht, Prüfsumme stimmt |
| Abgeschnittene Datei | erkannt und verworfen |
| Shell, fremde Befehle, `rsync`, SFTP, Port-Weiterleitung | abgelehnt |
| `..`, absoluter Pfad, Link, fremde Datei löschen, `.backup-ok` | abgelehnt |
| Ticket entzogen, SSH-Verbindung noch offen | der nächste Auftrag wird abgelehnt |
| Schlüssel nach `expiry-time` | Anmeldung abgelehnt |
| Tempo vom Quellserver | rund 10 MB/s zum Ziel, rund 155 MB/s zum RAVEN-Server |

Das Tempo ist eine einzelne Messung mit 250 MB je Lauf über eine Verbindung. Beim RAVEN-Server wurde nur das Netz gemessen, ohne Schreiben auf die Platte. Ob das Ziel, die Strecke oder der Empfänger bremst, ist offen. Die übrigen Ziele wurden nicht mit einem echten Ticket geprüft.

## Grenzen von „direkt“

- Der RAVEN-Server liegt nah an den Quellen. Ein entfernteres Ziel kann den nächtlichen Lauf verlängern, und solange hält der Agent Dumps und Archive offen. In der Probe war der Weg zum RAVEN-Server rund fünfzehnmal so schnell.
- Explorer und Wiederherstellung holen Stände außerhalb erst über das Netz.
- Das Portal bleibt nötig: ohne Portal kein Auftrag und kein Ticket. Die Daten laufen nicht mehr darüber, die Steuerung schon.

Empfehlung: Große Server-Backups behalten den RAVEN-Server als Hauptziel. Direkt schreiben zuerst Applikationen, danach einzelne Server, bei denen es Platz oder Zeit spart.
