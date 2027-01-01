# RAVEN

**Recovery, Archiving, Verification, Events & Notification** ist eine selbst gehostete Plattform für Backup-Orchestrierung, Statusüberwachung, Wiederherstellung und Benachrichtigung.

RAVEN verbindet ein TLS-geschütztes Verwaltungsportal mit einem schlanken Python-Agenten. Backup-Quellen werden per Einmal-Curl-Befehl onboarded, erhalten eine zentral verwaltete Policy und streamen Archive direkt per SSH auf das Zielsystem. Eine externe Datenbank oder ein vorgeschalteter Webserver ist nicht erforderlich.

## Funktionen

- Policy-basierte Sicherung von Dateisystempfaden als Current Sync oder persistentes `tar.zst`
- zentral gepflegte Wunschzeit und Backup-Intervall je Policy, die der Agent bei jedem Abruf live übernimmt
- je Policy einstellbar, bei welchen Backup-Ereignissen eine Mail entsteht, und je Checker-Lauf, bei welchen Prüfergebnissen
- MariaDB-Dumps lokal und automatisch erkannter MariaDB-/MySQL-Container einschließlich optionaler Benutzer und Rechte
- PostgreSQL-Dumps lokaler Cluster und automatisch erkannter Docker-Container einschließlich Rollen, auf jedem Port und Socket
- geprüfte Online-Dumps aller SQLite-Datenbanken in den gesicherten Ordnern und Volumes
- Docker-Volumes als eigene Archive; neue Volumes sind ohne Zutun dabei
- Applikations-Backups einzelner Datenbanken, Ordner, Container und Volumes zu festen Zeiten, mit eigener Aufbewahrung und Start per Web, API oder am Server
- Auslagerung fertiger Applikations-Backups auf SFTP- und S3-Speicher, auf Wunsch mit Kopien an mehreren Zielen, mit eigenem Inventar und Re-Index
- zentrales Scheduling mit zufälligem Startversatz, Laufstatus, Protokolle, Rotation und Speicherwarnungen
- Erkennung unveränderter Sicherungen über SHA-256-Prüfsummen statt über die Byte-Größe
- Backup Explorer für Verzeichnisse, Zstandard-Archive und einzelne Downloads
- lokale Benutzer und Rollen, Anmeldung per Passwort oder Passkey, kurzlebige Deployment-Tokens sowie isolierte SSH-Zielkonten
- integriertes SQLite, Plain-SMTP-Benachrichtigungen und Let's Encrypt per Cloudflare- oder manueller DNS-01-Challenge
- Replikation auf beliebig viele Spiegelserver mit eigenem Intervall: nur der neueste Stand je Host oder der gesamte Bestand mit eigener Aufbewahrung
- tägliche Snapshot-Rotation ganzer Server über die API des Hosters (derzeit Contabo), unabhängig von den Backups
- Aktivitätsfeed auf der Übersicht über eingegangene Backups, Checkerläufe und Verwaltungsaktionen
- Liveness- und Readiness-Endpunkte für externes Monitoring

Dieses Repository enthält drei zusammengehörige Komponenten:

- `backupscript/backup_job.py`: Agent für direkte SSH-Backups von `/etc`, `/home` und optional MariaDB.
- `backup_check.py`: zentraler, zustandsbehafteter Backup- und Speicherplatz-Checker.
- `portal/`: öffentlich erreichbares, TLS-geschütztes Onboarding- und Statusportal.

Das Portal modelliert wiederverwendbare Backup-Policies. Jeder Server besitzt genau eine Policy; jeder konfigurierte Pfad wird entweder als aktuelle `sync`-Kopie oder als direkt gestreamtes `tar.zst` gesichert. Alle persistenten MariaDB- und Dateisystem-Sicherungen sind Zstandard-komprimiert. Jeder Queue-Auftrag enthält einen unveränderlichen Policy-Snapshot, damit spätere Änderungen laufende oder bereits wartende Backups nicht beeinflussen. Eine bestehende Policy lässt sich in der Detailansicht als Vorlage duplizieren – die Kopie übernimmt Zeitplan, Mailereignisse, MariaDB-Optionen und alle Pfadregeln, bleibt aber zunächst ohne Serverzuweisung. Nicht mehr zugewiesene Policies können Administratoren dort ebenso sicher löschen; historische Auftragssnapshots bleiben erhalten.

Produktionspfade:

- Backup-Agent: `/root/backup` mit `/root/backup-job.toml`
- Checker: `/root/backup_check.py` mit `/root/backup-check.toml`
- Portal: `/opt/raven`, Konfiguration `/etc/backup-portal/config.toml`
- Portal-Service: `raven.service`

Der Zielserver führt den Checker als überlappungsgeschützten Portal-Worker aus. Zeitplan, manuelle Checks, Dry-Runs, Force-Reports und SMTP-Prüfungen werden im Webinterface verwaltet; ein separater Checker-Cronjob ist nicht erforderlich.

Die Beispielkonfigurationen enthalten ausschließlich Platzhalter. Deployment- und Agent-Tokens werden nur gehasht in SQLite gespeichert; private SSH-Schlüssel entstehen ausschließlich auf dem jeweiligen Quellserver.

## Sicherheitsmodell und Secrets

RAVEN ist für einen dedizierten Backup-Zielserver vorgesehen. Das Portal läuft bewusst als `root`, weil es isolierte Linux-Zielkonten und deren `authorized_keys` verwaltet. Betreibe es nicht gemeinsam mit nicht vertrauenswürdigen Workloads und beschränke Portal- und SSH-Port zusätzlich über Host- oder Netzwerk-Firewalls.

Alle vom Betreiber verwalteten Secrets lassen sich im Webinterface setzen oder rotieren:

- Portal-Benutzerpasswörter unter **Einstellungen → Benutzer**
- eigene Passkeys unter **Konto & Passkeys**
- SMTP-Benutzer und -Passwort unter **Einstellungen → SMTP**
- Cloudflare API-Token unter **Einstellungen → Zertifikate**; der Wert wird nach dem Speichern nie wieder angezeigt
- Deployment- und Agent-Tokens werden vom Portal erzeugt und nicht als Klartext in SQLite gespeichert

Das interne Session-/Verschlüsselungssecret wird bei der Installation zufällig erzeugt und root-only gespeichert. SMTP-Passwort und Cloudflare-Token liegen ausschließlich verschlüsselt in SQLite; die TOML-Dateien enthalten nach abgeschlossener Installation keine Betreiber-Zugangsdaten. Die `.gitignore` schließt typische Secret-, Schlüssel-, Datenbank- und Laufzeitdateien aus.

SMTP ist absichtlich auf unverschlüsseltes Plain-SMTP ohne STARTTLS oder SMTPS beschränkt. Verwende dafür ausschließlich einen vertrauenswürdigen internen SMTP-Relay beziehungsweise einen anderweitig geschützten Netzwerkpfad; Anmeldedaten und Mailinhalt sind auf einem ungeschützten Transportweg sonst mitlesbar.

## Vollautomatische Installation des Zielservers

### Voraussetzungen

Der Zielserver benötigt:

- Debian 12 oder neuer beziehungsweise Ubuntu 22.04 oder neuer
- `root`-Zugriff und funktionierenden Internetzugang für APT, Python-Pakete und optional Let's Encrypt
- einen öffentlichen DNS-A/AAAA-Eintrag des Portal-Hostnamens auf den Zielserver
- einen erreichbaren hohen TCP-Port für HTTPS, standardmäßig `49180`
- einen erreichbaren TCP-Port für eingehende Backup-SSH-Verbindungen, standardmäßig `49150`
- bei `letsencrypt-dns-cloudflare` ein auf die betreffende Zone begrenztes Cloudflare-API-Token mit `Zone DNS Edit`; für automatische Zone-Erkennung zusätzlich `Zone Read`
- beim manuellen Fallback `letsencrypt-dns-manual` Schreibzugriff auf die DNS-Zone für den jeweils angezeigten TXT-Eintrag; Port 80 und ein lokaler Webserver sind in beiden DNS-Modi nicht erforderlich
- nur beim alternativen `letsencrypt-http` zusätzlich TCP-Port `80` für HTTP-01-Ausstellung und Erneuerung
- SMTP-Zugangsdaten und eine E-Mail-Adresse für den initialen Administrator

Der Installer ergänzt den konfigurierten SSH-Port, entfernt aber keine bestehenden SSH-Ports. Ist UFW bereits aktiv, werden die benötigten Regeln idempotent ergänzt. Eine inaktive Firewall wird bewusst nicht automatisch aktiviert, damit kein bestehender Remote-Zugang ausgesperrt wird. Bei einer vorgelagerten Cloud-Firewall oder Security Group müssen dieselben Ports dort separat erlaubt werden.

### 1. Repository auf den Zielserver übertragen

Das vollständige Repository muss auf dem Zielserver vorhanden sein. Der Installer verwendet Dateien aus `portal/`, `backupscript/` und dem Repository-Root. Beispiel mit Git:

```sh
git clone https://github.com/cpfaffinger/RAVEN.git /root/raven
cd /root/raven
```

Alternativ kann das Arbeitsverzeichnis per SCP oder RSYNC übertragen werden. Beispielkonfigurationen dürfen angepasst werden, produktive Kennwörter gehören jedoch nicht in das Repository.

### 2. Interaktive Installation starten

Auf einem frischen oder bereits eingerichteten Zielserver wird die vollständige Installation als `root` gestartet:

```sh
sudo bash install.sh
```

Der Assistent installiert und validiert zuerst sämtliche System- und Python-Abhängigkeiten. Anschließend fragt er folgende Einstellungen ab:

| Einstellung | Bedeutung | Standard |
| --- | --- | --- |
| DNS-Basisdomain | Zentrale Domain und Cloudflare-Zone, z. B. `example.com` | vorhandene Konfiguration bzw. erkannter Hostname |
| Portal-Subdomain | Optionaler Präfix, z. B. `backup`; leer verwendet die Basisdomain direkt | aus vorhandener Konfiguration |
| HTTPS-Port | Hoher Port des Webportals | `49180` |
| Backup-SSH-Port | SSH-Zielport der Backup-Agenten | `49150` |
| Zielhostname | Erwartete Ausgabe von `hostname` auf dem Backupserver | automatisch erkannt |
| Admin-Benutzer und Passwort | Erstes lokales Portal-Administratorkonto | `admin`, Passwort mindestens 12 Zeichen |
| SMTP | Host, Port, Benutzer, Passwort und Absender; die initiale Admin-E-Mail wird als erster Empfänger aktiviert, Transport ist fest Plain-SMTP | vorhandene Werte bzw. Vorbelegung |
| Checker-Intervall | Abstand zentraler Backupprüfungen | `60` Minuten |
| Freispeichergrenze | Alarm, wenn der freie Anteil darunter fällt | `15` Prozent |
| Aufbewahrung | Initiale Policy-Retention für vollständige persistente Backup-Stände | `7` Tage |
| Cleanup-Stunde | Lokale Stunde, ab der die tägliche Rotation läuft; war der Checker in dieser Stunde nicht aktiv, holt sein nächster Lauf sie nach | `23` Uhr |
| Bestandsimport | Import vorhandener `backup_*`-Systemkonten | aktiviert |
| TLS-Modus | Cloudflare-DNS-Automatik, manueller DNS-Fallback, HTTP-01 oder vorhandene Zertifikatsdateien | `letsencrypt-dns-cloudflare` |

Das Admin-Passwort wird verdeckt abgefragt. Das SMTP-Passwort kann bei einer erneuten Installation durch eine leere Eingabe unverändert übernommen werden.

SMTP wird bei der Initialisierung in die eingebettete SQLite-Datenbank übernommen und danach im Webinterface zentral verwaltet; das Passwort ist mit dem Portal-Master-Secret verschlüsselt. Empfänger werden ausschließlich unter **Einstellungen → Benutzer** über E-Mail-Adresse und **Mails erhalten** gesteuert. Wann überhaupt eine Mail entsteht, steht bei den auslösenden Stellen: Backup-Ereignisse in der Policy, Prüfergebnisse unter **Checker**. Nur aktive, freigeschaltete Benutzer erhalten Berichte. Checker laden die Liste bei jedem Lauf; Agenten übernehmen Änderungen beim nächsten Poll als atomare Konfigurationsaktualisierung. Beide Versandwege verwenden bewusst ausschließlich Plain-SMTP ohne STARTTLS oder SMTPS.

Domain und Onboarding-Werte werden bei der Erstinstallation aus den Assistentenangaben in die eingebettete SQLite-Datenbank übernommen und danach admin-only unter **Einstellungen → Portal** verwaltet. Der resultierende FQDN gilt zentral für Portal- und Curl-Links, Agent-Endpunkte, SSH-Onboarding, Trusted Hosts, Let’s Encrypt und die Cloudflare-Zone. Ein Domainwechsel wird zunächst vorgemerkt und erst nach erfolgreicher Ausstellung des passenden Zertifikats atomar aktiviert. Nur Listeneradresse/-port, TLS-Bootstrap-Pfade, Dateipfade und Master-Secret bleiben als bootkritische Werte in der root-only TOML.

### 3. Automatisch ausgeführte Installationsschritte

Nach der Abfrage erledigt das Skript automatisch:

- Bereitstellung der Anwendung unter `/opt/raven` in einer isolierten Python-Umgebung
- Erzeugung minimierter root-only TOML-Basiskonfigurationen ohne SMTP- oder Cloudflare-Zugangsdaten
- Initialisierung bzw. Migration der eingebetteten SQLite-Datenbank
- Anlage oder Aktualisierung des lokalen Admin-Kontos
- optionalen Import vorhandener `backup_*`-Systembenutzer
- Konfiguration eines zusätzlichen OpenSSH-Ports, ohne bestehende SSH-Ports zu entfernen
- UFW-Freigaben, sofern UFW bereits aktiv ist; eine inaktive Firewall wird nicht ungefragt aktiviert
- Let's-Encrypt-DNS-01 mit sichtbarem TXT-Record und Propagations-Wartephase, optional HTTP-01 oder vorhandene TLS-Dateien
- täglichen systemd-Erneuerungstimer und Portalansicht für Zertifikat, Challenge und Certbot-Ergebnis
- Aktivierung des gehärteten `raven.service`
- abschließende Liveness-, Readiness-, Port- und Dienstprüfung

Die SQLite-Datenbank liegt unter `/var/lib/backup-portal/portal.db`; ein externer Datenbankserver ist nicht erforderlich. Eine bestehende Datenbank wird migriert und nicht ersetzt. Vor Änderungen legt der Installer konsistente Zeitstempel-Backups von Datenbank und Konfiguration an. Bei einer erneuten Ausführung bleibt das Session-Secret erhalten; das eingegebene Admin-Passwort wird bewusst aktualisiert und vorhandene Sitzungen dieses Benutzers werden beendet.

### 4. Installation verifizieren

Am Ende gibt der Installer Portal-URL und relevante Pfade aus. Zusätzlich können die Prüfungen manuell wiederholt werden:

```sh
systemctl status raven --no-pager
journalctl -u raven -n 100 --no-pager
curl --fail https://backup.example.com:49180/livez
curl --fail https://backup.example.com:49180/readyz
```

`/livez` prüft den laufenden Webprozess. `/readyz` prüft zusätzlich SQLite, Scheduler, Checker, Ziel-Home, Tokenverschlüsselung und benötigte Agent-Dateien. Der Hostname und Port in den Beispielen müssen durch die gewählten Werte ersetzt werden.

Danach im Browser `https://<Portal-Hostname>:<HTTPS-Port>` öffnen und mit dem während der Installation angelegten Admin anmelden. Die sinnvolle Reihenfolge im Portal ist:

1. Unter **Policies** eine Backup-Policy anlegen oder die Standard-Policy prüfen.
2. Unter **Neuen Server onboarden** Quelle, Policy, Logging und Mailverhalten festlegen; Wunschzeit und Intervall kommen aus der Policy.
3. In den Clientdetails ein Deployment-Token erzeugen.
4. Den angezeigten Curl-Befehl einmalig als `root` auf dem Quellserver ausführen.
5. Agent-Readiness, ersten Portal-Poll und später das Ergebnis des geplanten Backups im Dashboard kontrollieren.

Ein bereits onboardeter Server kann aus den Clientdetails jederzeit **erneut deployt** werden. Das Re-Deployment installiert Agent, Konfiguration, SSH- und Cron-Block frisch und vergibt ein neues Agent-Token. Standardmäßig ist dabei **Neuen SSH-Schlüssel erzeugen** aktiv: Der Bootstrap legt den bisherigen `raven_backup_*`-Schlüssel beiseite, erzeugt einen frischen Ed25519-Schlüssel, und das Portal ersetzt den Eintrag in `authorized_keys`, sodass der alte Schlüssel sofort seinen Zugang verliert; nach erfolgreicher Registrierung wird er auf der Quelle gelöscht. Scheitert die Registrierung, bleibt der alte Schlüssel als `raven_backup_<slug>.replaced-<Zeitstempel>` für ein Zurückrollen erhalten. Ohne diese Option ist das Re-Deployment idempotent: vorhandene RAVEN-Schlüssel werden wiederverwendet. Historische `pulseone_backup_*`-Identitäten werden ohne Schlüsselrotation in den aktuellen `raven_backup_*`-Pfad übernommen, und der öffentliche Schlüssel wird stets neu aus dem privaten Schlüssel abgeleitet.

Wird ein Quellserver **umbenannt**, ist kein neues Onboarding nötig. Der Agent ist an den Hostnamen gebunden, für den er ausgeliefert wurde, und das Portal weist Abfragen unter einem anderen Namen ab. Meldet sich der Agent unter einem neuen Namen, zeigt die Clientdetailseite das an und übernimmt ihn per Knopf; alternativ lässt sich der Name unter **Konfiguration → Quellhostname** direkt setzen (er muss `hostname -f` auf der Quelle entsprechen). Das Portal erhöht dabei die Konfigurationsversion, der Agent erhält beim nächsten Poll die angepasste Konfiguration, und Token, SSH-Schlüssel, Zielkonto und bisherige Backups bleiben unverändert.

### Nicht-interaktive Installation

Für automatisierte Installationen steht `sudo -E bash install.sh --non-interactive` zur Verfügung. Die erforderlichen und optionalen Umgebungsvariablen zeigt `bash install.sh --help` an. Geheimnisse sollten dabei aus einer geschützten Deployment-Umgebung kommen und nicht in Shell-History oder Repository abgelegt werden.

Beispiel mit verdeckter Kennworteingabe:

```sh
read -r -s -p "Admin-Passwort: " ADMIN_PASSWORD; export ADMIN_PASSWORD; echo
read -r -s -p "SMTP-Passwort: " SMTP_PASSWORD; export SMTP_PASSWORD; echo
export DOMAIN_TLD="example.com"
export DOMAIN_SUBDOMAIN="backup"
export ACME_EMAIL="admin@example.com"
export SMTP_HOST="smtp.example.com"
export SMTP_PORT="2525"
export SMTP_USERNAME="backup-notification"
export SMTP_FROM="backup@example.com"
export SMTP_TO="admin@example.com"
sudo --preserve-env=DOMAIN_TLD,DOMAIN_SUBDOMAIN,ACME_EMAIL,ADMIN_PASSWORD,SMTP_PASSWORD,SMTP_HOST,SMTP_PORT,SMTP_USERNAME,SMTP_FROM,SMTP_TO \
  bash install.sh --non-interactive
unset ADMIN_PASSWORD SMTP_PASSWORD
```

Für `TLS_MODE=existing` müssen zusätzlich `TLS_CERT_PATH` und `TLS_KEY_PATH` auf eine lesbare Zertifikatskette und den dazugehörigen unverschlüsselten privaten Schlüssel zeigen. Das Zertifikat muss zum Portal-Hostname passen.

### Let's Encrypt über DNS-01

`letsencrypt-dns-cloudflare` ist der empfohlene Modus und benötigt keinen lokalen Nginx, Apache oder Listener auf Port 80. Der Installer prüft zuerst das Cloudflare-Token und ermittelt die Zone anhand der optional angegebenen Zone-ID oder automatisch anhand des Zertifikatsnamens. Derselbe gefahrlose Token-/Zone-Lesetest kann später im Menü **Einstellungen → Zertifikate** erneut ausgeführt werden; Ergebnis und Laufzeit erscheinen auch unter **Prozesse**. Certbot erzeugt anschließend einen DNS-01-Token; der Hook legt exakt diesen TXT-Record über die Cloudflare API an, wartet auf die Sichtbarkeit über alle konfigurierten Resolver und löscht exakt die zurückgelieferte Record-ID nach der Validierung wieder.

Die admin-only Seite **Prozesse** fasst Portal-Dienst, Scheduler, Checker-Worker, Zertifikatstimer und -dienst sowie die Historien von Backup-Aufträgen, Checker-, Policy-Cleanup-, ACME- und Cloudflare-Läufen zusammen. Dort kann jede Policy zunächst als löschfreie Vorschau oder nach ausdrücklicher Bestätigung als tatsächlicher Cleanup gestartet werden. Der Lauf ist strikt auf die aktiven Zielkonten dieser Policy begrenzt, verwendet deren Retention und Mindeststände, sendet keine Mail und startet nicht parallel zu einem Checker oder zu einem aktiven/eingeplanten Backup derselben Policy. Sie zeigt bewusst nur von RAVEN verwaltete Abläufe und keine vollständige Betriebssystem-Prozessliste.

Das Token wird bei der Erstinstallation verdeckt abgefragt, nach der Zertifikatsausstellung verschlüsselt in SQLite übernommen und aus der temporären Credentials-Datei entfernt. Danach werden Token, optionale Zone-ID und TTL ausschließlich unter **Einstellungen → Zertifikate** verwaltet. Das Portal zeigt weder Token noch API-Header an. Empfohlen ist ein eigenes API-Token, das auf genau die Zertifikatszone beschränkt ist. Bei gesetzter Zone-ID genügt `Zone DNS Edit`; für die automatische Zonensuche wird zusätzlich `Zone Read` benötigt. Globale API-Keys werden nicht unterstützt.

Der Datensatz hat dieses Schema:

```text
Typ:  TXT
Name: _acme-challenge.backup.example.com
Wert: <vom Installer oder Portal angezeigter ACME-Wert>
```

Jede reguläre DNS-01-Erneuerung erzeugt einen neuen Wert. Der tägliche `raven-cert-renew.timer` prüft, ob Certbot eine Erneuerung verlangt. Sobald eine neue Challenge läuft, zeigt das admin-only Menü **Einstellungen → Zertifikate** TXT-Name, TXT-Wert, Cloudflare-Status, Propagationsstatus, Resolver und Cleanup-Ergebnis. Anlage, Prüfung und Entfernung des Records laufen unbeaufsichtigt. Nach erfolgreicher Ausstellung wird das Portal neu gestartet, damit Uvicorn das rotierte Zertifikat lädt.

Existiert beim Setup bereits ein Zertifikat, kann der Assistent es unverändert übernehmen oder sofort kontrolliert per DNS-01 neu ausstellen. Im nicht-interaktiven Modus erzwingt `ACME_FORCE_REISSUE=yes` diese Migration und wartet ebenfalls auf den neuen TXT-Eintrag.

Für DNS-Zonen außerhalb von Cloudflare bleibt `letsencrypt-dns-manual` verfügbar. In diesem Modus zeigt das Portal den jeweils neuen TXT-Wert an und wartet auf dessen manuelle Anlage; Ausstellung, Prüfung, Ablage und Reload laufen danach automatisch weiter.

```sh
systemctl status raven-cert-renew.timer
journalctl -u raven-cert-renew.service
```

## Backupzeit und Intervall

Wunschzeit und Intervall gehören zur Backup-Policy und gelten damit für alle Server, die diese Policy verwenden. Unter **Policies** werden Stunde, Minute und Intervall gesetzt, unter **Einstellungen → Portal** die Vorbelegung für neu angelegte Policies.

Die Wunschzeit ist der Anker des Musters. Bei 24 Stunden ist genau ein Backup pro Tag zu dieser Uhrzeit fällig, bei sechs Stunden zusätzlich alle sechs Stunden ab diesem Anker. Erlaubt sind ausschließlich Teiler von 24 Stunden und ganze Vielfache von 24 Stunden bis zu einer Woche; damit bleibt der Anker über Tagesgrenzen hinweg stabil.

Der optionale **Startversatz** verteilt die Server um die Wunschzeit: Bei ± 15 Minuten startet jeder Server zu einem eigenen, aber gleichbleibenden Zeitpunkt zwischen 01:45 und 02:15, sodass nicht alle Quellen gleichzeitig auf den Zielserver schreiben. Der Versatz wird aus Server und Termin abgeleitet und ist deshalb reproduzierbar; er ist auf zwei Stunden und zusätzlich auf ein Viertel des Intervalls begrenzt, damit sich benachbarte Termine nicht überschneiden. Ein Backup, das irgendwo im Fenster gelaufen ist, erfüllt den Termin – ein vorgezogener Force-Lauf wird also nicht wiederholt.

Der zentrale Scheduler queued einen Auftrag, sobald der laufende Termin offen ist, also seit dem Termin noch kein erfolgreiches Backup vorliegt. Der Agent prüft dieselbe Regel anschließend selbst:

- Bei jedem Poll liefert das Portal Wunschzeit, Intervall, den laufenden Termin und den Zeitpunkt des letzten Erfolgs mit. Eine geänderte Policy wirkt deshalb ab dem nächsten Abruf, ohne dass ein Client neu ausgerollt werden muss.
- Der Agent vergleicht das Portalergebnis mit seinem lokalen Zustand unter `/var/lib/raven-backup/` und lehnt einen Auftrag ab, solange der Termin bereits durch ein erfolgreiches Backup erfüllt ist. Der Auftrag erscheint dann als `SKIPPED`.
- Nur ein ausdrücklich erzwungener Auftrag umgeht die Prüfung: das Kontrollkästchen **Intervall ignorieren (Force)** in den Clientdetails oder `--force` beim direkten Aufruf des Agenten.

Auch das Agent-Skript selbst wird über denselben Kanal aktuell gehalten: Der Agent meldet die Prüfsumme seiner Datei, und das Portal liefert bei Abweichung die aktuelle Fassung aus. Sie wird geprüft, atomar geschrieben und ab dem folgenden Lauf verwendet.

Diese Selbstaktualisierung kann erst greifen, wenn auf der Quelle einmal ein Agent mit dieser Fähigkeit liegt. Quellserver, die noch mit einer älteren Fassung onboarded wurden, brauchen daher genau einmal ein erneutes Deployment über den Curl-Befehl; danach kommen weitere Agentversionen automatisch. Bis dahin bleibt der Zeitplan trotzdem wirksam, weil bereits der zentrale Scheduler nur zum fälligen Termin einen Auftrag erzeugt – die zusätzliche Prüfung auf dem Client fehlt lediglich.

Die Frist des Checkers folgt dem Intervall der Policy: Er alarmiert nach dem Anderthalbfachen des Intervalls, für den Tagesplan also weiterhin nach 36 Stunden. Ein Eintrag unter `max_age_hours_by_user` in `backup-check.toml` bleibt eine bewusste manuelle Ausnahme und hat Vorrang.

Jeder registrierte Server bekommt bei jeder Prüfung ein Ergebnis, auch wenn seine Daten verschwunden sind: Fehlt sein Home, meldet der Checker einen Fehler. Liegt im Home-Root gar kein Zielkonto, nennt die Meldung als wahrscheinliche Ursache ein nicht eingehängtes Dateisystem. Konten unter `[monitor].ignore` sind ausgenommen. Beim direkten Aufruf des Skripts kennt der Checker die registrierten Server nicht; er meldet dann nur, wenn er überhaupt kein Zielkonto findet.

Auch die Rotation vollständiger datierter Backup-Ordner wird je Policy verwaltet. Eine Policy legt fest, ob das automatische Cleanup aktiv ist, nach wie vielen Tagen vollständige Stände ablaufen und wie viele der neuesten vollständigen Stände unabhängig vom Alter mindestens erhalten bleiben. `current/`-Spiegel werden nie durch diese Retention entfernt. Die globalen Sicherheitsfristen in `backup-check.toml` gelten weiterhin für unvollständige Läufe und historische Legacy-Dateien; bei direktem Standalone-Betrieb des Checkers dienen `snapshot_retention_days` und `minimum_snapshots_to_keep` als Fallback. Im Portalbetrieb räumt das Cleanup nur Konten auf, die im Portal eine Policy haben; das Home eines entfernten Servers bleibt vollständig liegen. Im Standalone-Betrieb nimmt ein Eintrag unter `[monitor].ignore` ein Konto auch vom Cleanup aus.

Die Übersicht zeigt den freien, belegten und gesamten Speicher des Dateisystems, auf dem der Backup-Home-Root liegt, einschließlich der konfigurierten Alarmgrenze. Zusätzlich misst ein Portal-Worker stündlich den gesamten belegten Platz jedes einzelnen `backup_*`-Homes. Dieser Wert umfasst alle datierten Stände, `current/`, Metadaten und Logs und kann über den Tabellenkopf sortiert oder von einem Administrator sofort neu gemessen werden. Er ist deshalb bewusst vom Volumen des letzten Backup-Laufs getrennt.

## Applikations-Backups

Neben dem Backup des ganzen Servers sichert RAVEN einzelne Applikationen öfter: eine Datenbank, einen Webordner, Docker-Container, Docker-Volumes oder jede Kombination daraus. Grundlage bleibt das Server-Backup. Eine Applikation gehört immer zu einem onboardeten Server und läuft über denselben Agenten, aber als eigener Lauf, mit eigener Policy, eigener Ablage und eigener Aufbewahrung.

Verwaltet wird das unter **Applikationen**:

1. **Policy** anlegen: feste Uhrzeiten (etwa `06:00, 14:00, 22:00`), ein Intervall in Stunden oder nur auf Anforderung, dazu Aufbewahrung, Mails und Speicherziel. Uhrzeiten gelten in der Zeitzone des RAVEN-Servers.
2. **Applikation** anlegen und einem Server zuordnen. Die Kennung (`goactive`) bestimmt den Ordner und lässt sich nicht mehr ändern. Aufbewahrung und Speicherziel der Policy kann jede Applikation überschreiben.
3. **Quellen** hinzufügen:

| Quelle | Was gesichert wird |
| --- | --- |
| MariaDB/MySQL | eine Datenbank oder `*` für alle samt Benutzern, am Server selbst oder in einem Container |
| PostgreSQL | eine Datenbank oder `*`, dazu Rollen und Konfiguration der Instanz |
| Ordner | `tar.zst`; SQLite-Datenbanken darin zusätzlich als geprüfter Dump |
| Docker-Volume | `tar.zst` mit Besitzern, Rechten und ACLs |
| Docker-Container | seine Konfiguration (`docker inspect`), alle seine Volumes und alle Datenbanken, die in ihm laufen; eingehängte Ordner als eigene Quelle aufnehmen |
| Ausschluss | Muster wie in den Policies der Server |

**Vollständig oder gar nicht:** Das Server-Backup sichert, was es findet. Eine Applikation nennt ihre Teile. Fehlt eine Datenbank, ein Ordner, ein Volume oder ein Container, schlägt der Lauf fehl, und die Policy meldet das per Mail.

**Das Server-Backup hat Vorrang.** Läuft es oder wartet es auf seinen Start, bleibt ein Applikations-Backup in der Warteschlange und startet danach von selbst. Auf einem Server läuft immer nur ein Backup. Ein schon laufendes Applikations-Backup wird nicht abgebrochen; das Server-Backup folgt dann mit dem nächsten Abruf. Ein verpasster Termin wird einmal nachgeholt, ein gescheiterter Termin nicht wiederholt.

### Backup von Hand starten

- **Weboberfläche:** „Backup jetzt starten“ auf der Seite der Applikation, für Administratoren und Viewer.
- **Auf dem Server selbst**, etwa durch einen anderen Agenten vor einem Update:

  ```bash
  python3 /root/backup --list-applications
  python3 /root/backup --application goactive          # Exit 0 fertig, 2 Fehler, 3 eingereiht
  python3 /root/backup --application goactive --wait   # wartet auch auf einen eingereihten Auftrag
  ```

- **API** mit einem Token aus **Applikationen → API**, wahlweise auf eine Applikation beschränkt:

  ```bash
  curl -X POST -H "Authorization: Bearer $TOKEN" https://backup.example.com:49180/api/v1/applications/goactive/backups
  curl -H "Authorization: Bearer $TOKEN" https://backup.example.com:49180/api/v1/backups/<id>
  ```

  Außerdem gibt es `GET /api/v1/applications`, `GET /api/v1/applications/<kennung>` und `GET /api/v1/applications/<kennung>/backups` mit Läufen und Inventar.

### Ablage und Aufbewahrung

Applikations-Backups liegen getrennt von den Servern unter `/home/app-backups/<kennung>/<lauf-id>/`. Der Ordner gehört dem Konto des Servers, damit sein Agent hineinschreiben kann. Der Aufbau entspricht dem eines Server-Laufs (`database/`, `mariadb/`, `postgresql/`, `filesystem/`, `volumes/`, `sqlite/`, dazu `containers/`). Nur Läufe mit `.backup-ok` zählen. Abgelaufene Stände löscht das Portal; die neuesten vollständigen Stände bleiben bis zur eingestellten Mindestzahl, egal wie alt sie sind. Spiegelserver und Backup Explorer erfassen nur `backup_*` und damit keine Applikations-Backups.

Der Checker führt jede Applikation mit Zeitplan als `APP_<kennung>` und alarmiert, wenn der letzte Stand älter ist als das Anderthalbfache des größten Abstands zwischen zwei Terminen, wenn der letzte Lauf scheiterte oder wenn die Auslagerung hängt.

### Applikation wiederherstellen

Liegt der Stand auf einem Speicherziel, den ganzen Laufordner zuerst zurückkopieren. Danach gelten dieselben Schritte wie bei einem Server-Lauf, zuerst immer in eine Probedatenbank:

```bash
cd /home/app-backups/goactive/<lauf-id>/database/www_goactive_at
mariadb -e 'CREATE DATABASE probe'
zstdcat schema.sql.zst | mariadb probe
zstdcat data.sql.zst | mariadb probe      # bei großen Datenbanken stattdessen die Dateien unter tables/
```

## Speicherziele

Unter **Speicherziele** (admin-only) stehen alle Orte, an denen Backups liegen: der RAVEN-Server selbst und jedes andere System. Adresse, Zugangsdaten, Hostschlüssel, Kontingent und Bandbreite gibt es nur hier. Applikations-Policies und Spiegel wählen ein Ziel aus dieser Liste; die Seite zeigt, wer ein Ziel verwendet. Löschen lässt sich nur eines, das niemand mehr verwendet.

Ein Ziel kann Spiegel und Applikations-Backups zugleich aufnehmen. Im Zielordner liegen die Server unter `backup_<server>/<lauf-id>/` und die Applikationen unter `app-backups/<kennung>/<lauf-id>/`, genau wie unter `/home` auf dem RAVEN-Server. Ein Spiegel fasst nur `backup_*` an, der Re-Index der Applikationen nur `app-backups`. Backups, die frühere Versionen direkt in den Zielordner gelegt haben, verschiebt RAVEN beim ersten Kontakt dorthin, durch Umbenennen am Ziel und ohne neue Übertragung.

### Applikations-Backups auslagern

Fertige Applikations-Backups kann RAVEN auf ein anderes System verschieben. Der RAVEN-Server ist dann nur Zwischenspeicher: Nach dem Lauf kopiert er den Stand zum Ziel, vergleicht dort Dateien und Größen und löscht erst danach die eigene Kopie. Scheitert das, bleibt der Stand lokal liegen, und der nächste Durchgang (stündlich) versucht es erneut.

| Adapter | Ziel |
| --- | --- |
| `sftp` | jeder Server mit SSH und SFTP, per Schlüssel oder Passwort, mit gepinntem Hostschlüssel |
| `s3` | AWS S3 und kompatible Speicher; der Bucket muss bestehen |

**Mehrere Ziele:** Eine Policy hat genau ein Hauptziel, den RAVEN-Server oder ein Speicherziel, und dazu beliebig viele weitere Ziele. Jedes Backup geht zuerst zum Hauptziel. Was dort liegt, kopiert RAVEN auf die weiteren Ziele, auch Stände, die schon vor der Einstellung da waren, und Kopien, die der Re-Index als verloren meldet. Die Speicher reden nicht direkt miteinander: Die Daten laufen über den RAVEN-Server. Solange ein neuer Stand dort noch liegt, wird er gleich verteilt; später holt RAVEN ihn vom Hauptziel in den Ordner `/home/app-backups/.transfer` und löscht ihn danach wieder.

- Ein weiteres Ziel, das nicht antwortet, hält weder das Hauptziel noch die anderen auf. Die Kopie wird stündlich nachgeholt, bis dahin meldet der Checker die Applikation.
- Die Aufbewahrung gilt an allen Zielen gleich. Ein Stand zählt für die Mindestzahl nur einmal, egal wie viele Kopien es gibt. Ein Ziel, das gerade nicht erreichbar ist, wird beim Aufräumen ausgelassen und später nachgezogen.
- Wird ein weiteres Ziel abgewählt, bleiben seine Kopien liegen, bis sie ablaufen.
- Weicht eine Applikation beim Hauptziel von ihrer Policy ab, gelten die weiteren Ziele der Policy trotzdem.

RAVEN führt ein **Inventar** aller Stände und liest jedes Ziel regelmäßig neu ein (Standard: alle 24 Stunden, jederzeit von Hand). Der Re-Index erkennt fehlende und beschädigte Stände und nimmt auf, was schon am Ziel lag. Ist ein Ziel nicht erreichbar, ändert sich am Inventar nichts. Die Aufbewahrung gilt über alle Orte hinweg; vor jedem Löschen wird das Ziel neu gelesen.

**Nutzung und Kontingent:** Jeder Re-Index misst, wie viel im Zielordner liegt, fremde Dateien eingeschlossen; füllt auch ein Spiegel das Ziel, misst der bei jedem Lauf und der Re-Index nur einmal pro Woche. Dazwischen rechnet RAVEN jede Kopie und jede Löschung mit. Ein SFTP-Server nennt meist auch den Platz seiner Platte, S3 nicht. Bei vielen Anbietern gehört diese Platte aber dem ganzen Server. Mit einem **Kontingent in GB** je Ziel zeigt RAVEN deshalb nur noch dieses Volumen mit Belegung und Rest, wie bei den Spiegelservern, und prüft vor jeder Kopie, ob sie noch hineinpasst. Passt sie nicht, bleibt das Backup, wo es ist, der Checker meldet die Applikation, und RAVEN versucht es stündlich wieder. Um Platz zu schaffen, löscht RAVEN nichts außer der Reihe; Platz entsteht nur durch die Aufbewahrung oder ein höheres Kontingent. Liegt schon mehr am Ziel, als das Kontingent erlaubt, meldet der Checker das Ziel selbst.

**rsync:** Kann ein SFTP-Server auch rsync, überträgt RAVEN die Ordner damit. Eine abgebrochene Datei wird dann fortgesetzt und nicht von vorn begonnen, und die Dateien am Ziel sind nur für das eigene Konto lesbar (`600`, Ordner `700`). Eine Einstellung gibt es dafür nicht: RAVEN legt per SFTP eine Testdatei an und prüft, ob rsync sie am selben Ort findet. Geht das nicht oder bricht rsync ab, läuft die Übertragung per SFTP weiter. Auflisten, Prüfen und Löschen bleiben immer bei SFTP. Was ein Ziel nutzt, steht auf seiner Seite und im Ergebnis von **Verbindung prüfen**; die Bandbreitengrenze gilt für beide Wege.

Beim Anlegen eines SFTP-Ziels trägt **Home-Ordner ermitteln** den Home-Ordner des Benutzers ein. RAVEN meldet sich dafür einmal mit den eingegebenen Daten an und speichert nichts; ein Unterordner wie `raven/apps` bleibt erhalten und wird angehängt.

Zugangsdaten liegen verschlüsselt in SQLite und gehen nur über die Umgebung an `rclone`, nie über die Kommandozeile. Für rsync liegt der SSH-Schlüssel während der Verbindung in einem privaten temporären Ordner; ein Passwort bekommt `ssh` über die Umgebung. Die Backups selbst sind am Ziel **nicht zusätzlich verschlüsselt**. Ohne rsync bestimmt bei SFTP der Zielserver die Dateirechte; der Ordner sollte nur dem verwendeten Konto offenstehen (`chmod 700`).

### Neuen Adapter ergänzen

Eine Klasse nach dem Interface `StorageAdapter` in `portal/storage.py` schreiben und in `portal/storage_adapters.py` eintragen. Sie nennt ihre Felder und setzt neun Operationen um (auflisten, lesen, schreiben, Datei und Ordner hochladen, Ordner herunterladen, Ordner umbenennen, Datei und Ordner löschen). Formular, Verschlüsselung, Übertragung, Inventar und Aufbewahrung kommen ohne Änderung damit zurecht. Für alles, was `rclone` spricht (WebDAV, SMB, Azure), reicht eine Unterklasse von `RcloneAdapter`.

## Spiegelserver

Der Zielserver hält die Sicherungen so lange vor, wie es seine Rotation zulässt. Für eine zweite Kopie oder eine längere Historie repliziert RAVEN den Bestand aus `/home` per rsync auf beliebig viele entfernte Spiegel. Verwaltet werden sie admin-only unter **Spiegelserver**; wohin ein Spiegel schreibt, wählt man aus den [Speicherzielen](#speicherziele). Geeignet ist ein SFTP-Ziel mit Shell, Anmeldung per Schlüssel und absolutem Zielordner; je Ziel gibt es höchstens einen Spiegel.

Je Ziel wird eine **Strategie** gewählt:

| Strategie | Was auf dem Spiegel liegt |
| --- | --- |
| Nur den neuesten Stand je Host (Standard für neue Ziele) | Der letzte vollständige Lauf jedes Hosts, also der neueste Ordner mit `.backup-ok`, dazu `current/`. Ältere Stände verschwinden vom Spiegel. |
| Gesamten Bestand mit allen Ständen | Alle Laufordner, wie sie auf dem Zielserver liegen, begrenzt durch rsync-Optionen und Aufbewahrung (siehe Betriebsmuster unten) |

Beim **neuesten Stand** sucht RAVEN zu Beginn jedes Laufs je Zielkonto den neuesten vollständigen Lauf. Ein Lauf, der gerade noch geschrieben wird, zählt nicht. Fehlt ein Lauf auf dem Spiegel noch, legt RAVEN dort zuerst eine Hardlink-Kopie des vorherigen Stands unter dem neuen Namen an, ohne dessen Erfolgsmarker. Gegen diese Basis überträgt rsync nur, was sich geändert hat. Unveränderte Dumps und Archive gehen also nicht noch einmal über die Leitung, und die Kopie belegt keinen zusätzlichen Platz. Das Löschen des alten Stands und das Einsetzen der neuen Dateien geschieht erst am Ende des Transfers (`--delete-after --delay-updates`). Bricht ein Lauf ab, bleibt der vorherige Stand vollständig erhalten. Hat ein Konto noch gar keinen vollständigen Lauf, bleibt sein Ordner auf dem Spiegel unverändert.

**Schutz vor fehlenden Quelldaten:** Für rsync sieht ein nicht eingehängtes `/home` aus wie ein gelöschter Bestand. Vor jedem Transfer prüft RAVEN deshalb, ob die Konten da sind, und startet in zwei Fällen gar nicht erst: wenn im Home-Root kein einziges Zielkonto liegt oder wenn das Home eines registrierten Servers fehlt, dessen Linux-Konto noch besteht. Der Lauf endet als Fehler und der Checker meldet ihn, der Spiegel bleibt unverändert.

In vier weiteren Fällen laufen die übrigen Konten weiter, nur die Kopie des betroffenen Kontos bleibt samt älteren Ständen auf dem Spiegel, wie sie ist:

- Home und Linux-Konto fehlen, der Server steht aber noch im Portal, etwa nach dem Neuaufbau des Zielservers.
- Das Home enthält noch keinen vollständigen Lauf oder lässt sich nicht lesen.
- Der zuletzt als erfolgreich gemeldete Lauf fehlt im Home und es gibt keinen neueren, etwa weil unter dem Mountpunkt noch ein alter Stand liegt. Wurde dieser Lauf absichtlich gelöscht, gleicht RAVEN das Konto erst nach dem nächsten erfolgreichen Backup wieder ab.
- Das Home ist ein symbolischer Link; ihm folgt rsync nicht. Für eine andere Platte deshalb einen Mount verwenden.

Die Abschlussmeldung des Laufs nennt diese Konten unter „nicht abgeglichen“, das Protokoll den Grund. Erst wenn der Server aus dem Portal entfernt ist und sein Home fehlt, kann der nächste Lauf auch seine Kopie löschen; mit Schutzregel für die Laufordner oder ohne `--delete` bleibt sie liegen.

Eine laufende Rücksicherung erkennt RAVEN nicht: rsync legt den Erfolgsmarker eines Laufs an, bevor dessen Daten zurück sind. **Vor einer Rücksicherung vom Spiegel und nach einem Neuaufbau des Zielservers deshalb alle Spiegel pausieren**, bis die Homes vollständig und die Server wieder angelegt sind.

Schlägt ein Lauf fehl oder wird er durch einen Portal-Neustart unterbrochen, versucht RAVEN es nach 12 Stunden erneut, statt bis zum nächsten regulären Termin zu warten. Der Checker meldet einen solchen Lauf wie ein überfälliges Backup, siehe [Benachrichtigungen](#benachrichtigungen).

Bei dieser Strategie setzt RAVEN den Zeitpunkt der Löschung selbst. Aus den rsync-Optionen entfallen dafür `--delete*` und `--inplace`. Schutzregeln für Laufordner und die Aufbewahrung wirken hier nicht.

Repliziert werden ausschließlich die Zielkonten des Backupsystems, also die Ordner unterhalb des Home-Roots, die mit dem konfigurierten Benutzerpräfix beginnen. Alles andere im Home-Root – Freigaben, Handablagen, fremde Benutzerordner – bleibt außen vor. Hat ein früherer Lauf solche Ordner bereits kopiert, bleiben sie auf dem Spiegel unverändert liegen und werden im Laufprotokoll benannt; RAVEN löscht auf einem fremden Server nichts von sich aus.

Der private SSH-Schlüssel des Speicherziels liegt mit dem Portal-Master-Secret verschlüsselt in SQLite, wird nach dem Speichern nie wieder angezeigt und existiert während eines Laufs nur als root-only Datei unterhalb von `/run`, die danach wieder verschwindet.

Vor dem ersten Lauf muss der **Hostschlüssel** auf der Seite des Speicherziels gepinnt werden; der Knopf holt ihn per `ssh-keyscan` und zeigt den Fingerabdruck an. Repliziert wird ausschließlich mit `StrictHostKeyChecking=yes` gegen genau diesen Eintrag, und eine geänderte Adresse verwirft ihn wieder. Ohne Schlüssel oder Hostschlüssel läuft kein Spiegel an; bei einem, der schon gelaufen ist, gilt das als Fehler, den der Checker meldet.

Jedes Ziel hat sein eigenes **Intervall**, seine eigenen **rsync-Optionen** und seine eigene **Aufbewahrung**. So entstehen unterschiedlich lange Historien nebeneinander – etwa ein Spiegel über acht und ein zweiter über dreißig Tage:

| Einstellung | Bedeutung |
| --- | --- |
| Intervall | Stunden zwischen zwei Replikationsläufen dieses Ziels |
| rsync-Optionen | Übertragungsverhalten, z. B. `-a --delete --stats` oder `-avz --bwlimit=50M` |
| Aufbewahrung | Nur beim gesamten Bestand: Tage, nach denen Laufordner auf dem Spiegel entfernt werden; `0` entfernt nichts |

Die rsync-Optionen sind operatorseitig, laufen aber gegen eine Freigabeliste: erlaubt sind Optionen, die beschreiben *was* übertragen wird, niemals solche, die bestimmen *wie* die Gegenseite erreicht wird. `-e`, `--rsh`, `--rsync-path`, `--files-from` und Verwandte werden abgelehnt, weil sie fremde Programme starten könnten; Quelle, Ziel und SSH-Transport setzt RAVEN selbst.

Ein Lauf darf bis zu 24 Stunden dauern, weil ein Spiegel nach langem Intervall alle seither entstandenen Laufordner nachholen muss. Meldet das Ziel weniger als 1 GiB freien Speicher, startet die Replikation gar nicht erst und der Lauf nennt den vollen Zielspeicher als Ursache.

Die Aufbewahrung greift ausschließlich auf Verzeichnisse, die exakt wie ein Backup-Lauf eines Zielkontos aussehen (`<ziel>/backup_*/<lauf-id>`). Alles andere auf dem Spiegel bleibt unberührt, auch `current`-Spiegel und fremde Verzeichnisse.

### Drei Betriebsmuster für den gesamten Bestand

Wie weit die Historie eines Spiegels reicht, ergibt sich aus dem Zusammenspiel von rsync-Optionen und Intervall. Der Zielserver selbst rotiert vollständige datierte Stände nach der Retention der jeweils zugewiesenen Policy.

| Muster | Einstellung | Ergebnis |
| --- | --- | --- |
| Zweite Kopie | `-a --delete --stats`, kurzes Intervall | Ausfallsicherheit; die Historie entspricht der des Zielservers |
| Zeitversetzte Kopie | `-a --delete --stats`, langes Intervall | eingefrorener Stand des letzten Laufs; Größe begrenzt sich selbst |
| Durchgehende Historie | `-a --delete --stats --filter='P backup_*/[0-9]*'` plus Aufbewahrung | lückenlose Historie über die eingestellten Tage |

**Zeitversetzt:** Läuft ein Spiegel nur alle 30 Tage, hält er bis zum nächsten Lauf den Bestand von damals – kurz vor dem nächsten Lauf also Stände, die auf dem Zielserver seit über drei Wochen rotiert sind. Das kostet nichts an Platz und verzögert außerdem Schaden: Wird der Bestand auf dem Zielserver verschlüsselt oder gelöscht, bleibt bis zum nächsten Lauf Zeit, das zu bemerken. Der Preis ist eine Lücke: Zwischen dem eingefrorenen Stand und dem aktuellen Fenster des Zielservers liegt ein Zeitraum, aus dem nirgends mehr etwas wiederherstellbar ist, und beim nächsten Lauf verschwinden die alten Stände auf einen Schlag.

**Durchgehend:** Die Schutzregel `P backup_*/[0-9]*` nimmt die Laufordner von der Löschung aus. Der Zielserver rotiert weiter, auf dem Spiegel bleiben die älteren Stände liegen, und `current`-Spiegel folgen der Quelle trotzdem exakt, weil sie nicht geschützt sind. Begrenzt wird der Spiegel dann durch seine eigene **Aufbewahrung**; ohne gesetzte Aufbewahrung wüchse er unbegrenzt. Dieses Muster ist das einzige, das jeden Tag innerhalb des Fensters abdeckt.

Filterregeln sind auf die auswertenden Typen begrenzt (`P`/`protect`, `+`/`include`, `-`/`exclude`, `H`, `S`, `R`); `merge` und `dir-merge` sind ausgeschlossen, weil sie eine Regeldatei von der Platte lesen würden.

Ein eigener Portal-Worker führt immer nur eine Replikation gleichzeitig aus. Zu Beginn jedes Laufs wird der freie Speicher des Ziels über `df` ermittelt und in der Oberfläche ausgewiesen. Status, Dauer, übertragenes Volumen und die vollständige rsync-Ausgabe stehen je Lauf zur Verfügung, ein Lauf lässt sich jederzeit manuell auslösen, und die Ergebnisse erscheinen zusätzlich im Aktivitätsfeed der Übersicht. rsync-Status 24 gilt als Erfolg: er bedeutet nur, dass während des Laufs eine Datei verschwunden ist, was auf einem aktiven Backupbestand regelmäßig vorkommt.

Wird ein Ziel im Portal entfernt, verschwinden Zugangsdaten, Zeitplan und Historie – die bereits replizierten Daten auf dem Spiegel bleiben liegen.

## Snapshots

RAVEN kann einmal täglich einen Snapshot ganzer Server direkt beim Hoster anlegen. Verwaltet wird das admin-only unter **Snapshots**. Snapshots sind von den Backups getrennt: eigene Ziele, eigener Zeitplan, eigener Worker, kein Bezug zu Policies oder Agenten. Gesteuert werden sie vom Portal und nicht vom gesicherten Server; ein kompromittierter Quellserver hat damit keinen Zugriff auf die API.

1. Unter **Profile verwalten** ein **Profil** mit den API-Daten des Anbieters anlegen. Alle Werte liegen verschlüsselt in SQLite, geheime werden nie wieder angezeigt. Mehrere Profile je Anbieter sind möglich.
2. **Verbindung prüfen** meldet sich an und liest die Instanzen.
3. Unter **Server hinzufügen** den Server auswählen und die Uhrzeit festlegen; Standard ist 05:00 Uhr.

Die Übersicht zeigt je Server Profil, Status, letzten Snapshot, die letzten 14 Läufe und den nächsten Termin. Server, die ein Profil kennt, die aber keinen Snapshot haben, stehen als **Ohne Snapshot** in derselben Tabelle.

Jeder Lauf legt zuerst den neuen Snapshot `raven-JJJJMMTT-HHMMSS` (UTC) an, wartet, bis ihn der Anbieter in zwei aufeinanderfolgenden Abfragen fertig meldet, und löscht erst dann den vorherigen. Gelöscht werden ausschließlich Snapshots mit genau diesem Namensmuster. Von Hand angelegte bleiben unberührt, belegen aber einen Platz, wenn der Anbieter die Anzahl begrenzt; für die Rotation muss einer frei sein. Schlägt das Anlegen fehl, bleibt der bisherige Snapshot erhalten. Hat ein früherer Lauf mehrere eigene Snapshots hinterlassen, behält der nächste nur den neuesten fertigen.

Ein fehlgeschlagener oder unterbrochener Lauf wird nach zwei Stunden wiederholt. Der Checker führt jeden aktiven Server als `SNAPSHOT_<Name>` und meldet es, wenn der letzte Lauf fehlgeschlagen ist oder seit mehr als 36 Stunden kein Snapshot gelungen ist. Wird ein Server entfernt, bleiben seine Snapshots beim Anbieter bestehen. Ein Snapshot liegt auf derselben Infrastruktur wie der Server und ersetzt kein Backup.

### Anbieter

| Anbieter | Benötigte Werte | Besonderheit |
|---|---|---|
| Contabo | Benutzername, Kunden-ID, Client-Secret, Passwort des API-Benutzers | Meldet keinen Snapshot-Status; „fertig“ heißt, dass Contabo ihn auflistet |

Ein weiterer Anbieter ist eine Unterklasse von `snapshots.Provider` mit vier Operationen (Instanzen lesen, Snapshots lesen, anlegen, löschen) und den Feldern seines Profils, eingetragen in `portal/snapshot_providers.py`. Rotation, Datenbank, Formulare und Alarme bleiben unverändert.

Ein Profil kann so viel wie der Benutzer, zu dem es gehört. Empfohlen ist ein eigener Benutzer beim Anbieter, der nur Instanzen lesen sowie Snapshots lesen, anlegen und löschen darf.

## Anmeldung mit Passkey

Jeder Benutzer kann unter **Konto & Passkeys** beliebig viele Passkeys (bis zu 20) registrieren und danach auf der Anmeldeseite **Mit Passkey anmelden** wählen, ohne Benutzername und Passwort. Freigegeben wird mit Fingerabdruck, Gesicht oder Geräte-PIN; ohne diese Benutzerverifikation lehnt das Portal einen Passkey ab. Passwort-Login und Sperren über **Einstellungen → Benutzer** funktionieren unverändert weiter, und ein deaktivierter Benutzer kommt auch mit Passkey nicht hinein.

Ein Passkey ist an den Portal-FQDN als Relying Party und an den exakten Ursprung samt HTTPS-Port gebunden. Nach einem Domainwechsel müssen Passkeys daher neu registriert werden. Das Portal speichert nur den öffentlichen Schlüssel und einen Signaturzähler; ein Zähler, der bei einem Gerät mit eigenem Zähler nicht steigt, deutet auf einen kopierten Schlüssel und führt zur Ablehnung. Attestierungen werden bewusst nicht ausgewertet (`attestation: none`), weil sich nur ein bereits angemeldeter Benutzer einen Passkey hinzufügen kann. Die Prüfung steckt in `portal/webauthn.py` und benötigt außer `cryptography` keine weitere Bibliothek.

## Root-Crontab

Jede Policy kann zusätzlich die Crontab von root sichern (`crontab -u root -l`, also das, was `crontab -e` bearbeitet); die Option ist für alle bestehenden Policies aktiv und lässt sich in der Policy abschalten. Sie landet als `system/root-crontab.txt.zst` im Lauf. Hosts ohne installiertes `crontab` oder ohne Crontab für root werden nicht als Fehler behandelt; der Bericht (`crontab.available`, `crontab.present`) und die Erfolgsmail halten das fest. Wiederherstellen: `zstd -dc system/root-crontab.txt.zst | crontab -u root -`.

## PostgreSQL

Policies sichern neben MariaDB auch PostgreSQL, getrennt nach **Datenbanken** und **Rollen und Rechte**; beides ist für bestehende Policies aktiv. Der Agent sucht bei jedem Lauf selbst nach Instanzen:

- lokale Cluster: jeder Socket `.s.PGSQL.<port>` unter `/var/run/postgresql`, `/run/postgresql` oder `/tmp` ist ein Server; Zugriff per `runuser -u postgres` über Peer-Authentifizierung, bei einem anderen Port als 5432 mit `PGPORT` (unter Debian wählt `pg_wrapper` damit auch die passende Version)
- laufende Docker-Container, deren Image ein PostgreSQL-Server ist (Umgebung mit `PGDATA`, `PG_MAJOR` oder `PG_VERSION`, also auch PostGIS oder TimescaleDB) und in denen tatsächlich ein `postgres`-Prozess läuft; Zugriff per `docker exec` als der im Container gesetzte `POSTGRES_USER`. Hilfscontainer auf Basis des Server-Images, etwa für pgbackrest, die nur einen Server in einem anderen Container ansprechen, werden ignoriert

Port und Socket ermittelt der Agent selbst, kein Host braucht dafür eine Einstellung:

- Im Container listet er die Sockets in denselben drei Verzeichnissen sowie im Socket-Verzeichnis aus `$PGDATA/postmaster.pid`; der Port steht im Dateinamen. Er wird als `PGPORT` übergeben (`docker exec -e PGPORT=33026 …`), ein anderes Verzeichnis als `PGHOST`. Setzt der Container `PGPORT` oder `PGHOST` selbst und führen sie zum gefundenen Socket, bleibt es dabei.
- Jeder Socket ist ein eigener Server. Der einzige Server bzw. der auf Port 5432 behält seinen bisherigen Namen (`local`, `docker_<container>`), jeder weitere bekommt den Port angehängt (`local_5433`, `docker_<container>_6543`). Pfade und Verlauf eines Hosts mit einem Server ändern sich also nicht.
- Hat ein Container keinen Unix-Socket, fragt der Agent über TCP `127.0.0.1` an dem Port, den der Server-Prozess nennt (`-c port=…`, `-p …`, `--port=…` in `/proc/<pid>/cmdline`, sonst `postmaster.pid`, sonst 5432). Das Passwort liest erst die Shell im Container aus `POSTGRES_PASSWORD` oder der Datei aus `POSTGRES_PASSWORD_FILE` und reicht es als `PGPASSWORD` an `psql`/`pg_dump` weiter; es steht auf keiner Befehlszeile, in keinem Log und keiner Mail, und der Agent liest auch beim `docker inspect` keine Werte von Variablen, die nach Passwort oder Schlüssel aussehen.
- Scheitert die Verbindung, nennt der Grund im Bericht und in der Warnmail, was versucht wurde, etwa `(versucht: Socket /var/run/postgresql/.s.PGSQL.33026)` oder `(versucht: TCP 127.0.0.1:5432 (kein Unix-Socket in …))`. `manifest.json` hält den Weg je Instanz unter `connection` fest.

Je Instanz entstehen `postgresql/<instanz>/globals.sql.zst` (`pg_dumpall --globals-only`) und für jede Datenbank `postgresql/<instanz>/databases/<name>.sql.zst` (`pg_dump`, Klartext-SQL). `pg_dump` liest aus einem Snapshot und ist damit auch bei laufendem Server konsistent. Eine Policy nennt dabei nie einen Container oder eine Datenbank, jeder Host ermittelt seine Instanzen selbst; Server ohne PostgreSQL bleiben unberührt. Ist ein laufender Server nicht erreichbar (zum Beispiel Passwortanmeldung abgelehnt), wird er ausgelassen: Dateien und übrige Datenbanken werden trotzdem gesichert, der Lauf steht als Warnung im Agentenlog und im Bericht (`postgresql.skipped_instances`), und mit „Mail bei Fehler“ geht eine Warnmail raus.

Dasselbe gilt für einen Container, der während des Laufs entfernt wird, etwa mit einem Teststack: Zwischen Preflight und Dump können bei großen Datenbanken viele Minuten liegen.

- Scheitert ein Dump, fragt der Agent Docker bis zu 90 Sekunden lang nach allen Containern. Erst wenn der Container dreimal im Abstand von zehn Sekunden weder unter seinem Namen noch unter seiner ID vorkommt, lässt er den Server aus.
- Bereits Gespeichertes dieses Servers löscht er auf dem Ziel samt Prüfsummen. Was von dessen Datenverzeichnis oder Volume noch da ist, kommt als Rohkopie in die Archive, soweit die Policy den Ordner oder die Volumes sichert. Ein Volume mit eigenem Gerät hängt Docker mit dem Container aus; es wird stattdessen gemeldet.
- Nach allen Dumps, frühestens drei Minuten nach dem Auslassen, sieht er noch einmal nach. Ist der Container wieder da, weil sein Stack nur neu gestartet wurde, holt er den Dump nach. Liegen die Daten danach an einem anderen Ort, etwa in einem neuen anonymen Volume, kommt der alte Ort als Rohkopie mit.
- In allen anderen Fällen schlägt der Lauf fehl: wenn der Container noch läuft, nur gestoppt oder umbenannt ist, wenn Docker nicht antwortet und bei jedem Fehler eines lokalen Clusters.

Liegt das Datenverzeichnis einer gedumpten Instanz unterhalb eines Policy-Pfads – etwa ein Bind-Mount unter `/etc/docker/compose/…` –, lässt der Agent es im Archiv bzw. im Current-Sync aus und vermerkt das im Laufprotokoll. Eine Kopie der laufenden Datenbankdateien wäre ohnehin nicht konsistent und würde den Platz verdoppeln.

Weitere Ausschlüsse legt jede Policy unter **Ordner → Ausschlüsse** fest. Sie gelten für alle Ordner der Policy, für Archiv und Current-Sync gleich:

- `/etc/compose/chargeglobe/data/backups`: absoluter Pfad, wirkt nur unter dem Ordner, in dem er liegt
- `terrain-cache`, `*.tmp`, `data/backups`: Name oder Pfadende in jeder Tiefe
- `*`, `?` und `[…]` gelten innerhalb eines Namens; `**` und `\` sind gesperrt

Der Agent übersetzt sie in `tar --exclude` (mit `--wildcards --no-wildcards-match-slash`, absolute Muster verankert) und `rsync --exclude`, Letzteres mit `--delete-excluded`, damit `current/` genau dem entspricht, was die Policy sichert. Das Manifest führt sie unter `policy.exclude_patterns` und je Quelle unter `exclude_patterns`.

Wiederherstellen:

```sh
zstd -dc globals.sql.zst | psql -U postgres            # Rollen zuerst
createdb -U postgres zieldatenbank
zstd -dc databases/app.sql.zst | psql -U postgres -d zieldatenbank
```

Für TimescaleDB vor dem Einspielen `SELECT timescaledb_pre_restore();` und danach `SELECT timescaledb_post_restore();` in der Zieldatenbank ausführen.

Läuft der Zielserver nicht auf Port 5432 am Standard-Socket, Port und gegebenenfalls Socket-Verzeichnis mitgeben, wie es auch der Kopf von `restore.sh` beschreibt:

```sh
PSQL="docker exec -i -e PGPORT=33026 <container> psql -U postgres" sh restore.sh
PSQL="runuser -u postgres -- psql -p 5433" sh restore.sh          # zweiter lokaler Cluster
```

## SQLite

Eine SQLite-Datei, die im Betrieb kopiert wird, kann unbrauchbar sein. Mit der Policy-Option **SQLite-Datenbanken** sucht der Agent deshalb in allen Ordnern der Policy und in den gesicherten Docker-Volumes nach Datenbanken und dumpt jede über SQLites Online-Backup-API. Für bestehende Policies ist die Option aus.

- Erkannt wird am Dateikopf (`SQLite format 3`), nicht an der Endung. Leere Dateien sind keine Datenbank und kein Fehler. Ausschlüsse der Policy gelten auch hier; Datenverzeichnisse gedumpter PostgreSQL-Server werden nicht durchsucht.
- Der Dump enthält auch, was nur im WAL steht. Schreiber laufen im WAL-Modus weiter. Bleibt eine Datenbank gesperrt, gibt der Agent nach zwei Minuten auf.
- Jeder Dump durchläuft `PRAGMA quick_check`, bevor er als `sqlite/<pfad>.zst` abgelegt wird. Bis dahin liegt er neben der Zustandsdatei unter `/var/lib/raven-backup`, das so viel freien Platz braucht wie die größte Datenbank plus 256 MB.
- Nur nach gelungenem Dump fehlen die Live-Datei und ihre `-wal`, `-shm` und `-journal` im Archiv des Ordners. Sonst bleibt dort die Rohkopie, und mit „Mail bei Fehler“ nennt eine Warnmail Datei und Ursache. Der Lauf selbst gilt als erfolgreich.

## Docker-Volumes

Mit der Policy-Option **Docker-Volumes** wird jedes Volume des Hosts als `volumes/<name>.tar.zst` gesichert, mit numerischen Besitzern, Rechten, ACLs und erweiterten Attributen. Für bestehende Policies ist auch sie aus. Ein neues Volume ist beim nächsten Lauf dabei. Ausgelassen werden nur

- Volumes, die die Policy ausschließt: `/var/lib/docker/volumes/<name>` oder ein Namensmuster wie `*_cache`; ein tieferer Pfad wie `/var/lib/docker/volumes/<name>/_data/tmp` nimmt nur diesen Teil aus
- Datenverzeichnisse, die ein PostgreSQL- oder MariaDB-Dump desselben Laufs abdeckt; ist der Server nicht erreichbar oder wird sein Container während des Laufs entfernt, kommt das Volume als Rohkopie mit
- leere Volumes und solche, die ohnehin unter einem Ordner der Policy liegen

Log und Manifest (`docker_volumes.volumes`) nennen für jedes Volume Status und Grund. Was sich nicht sichern lässt – fremder Treiber, nicht eingehängtes Netzlaufwerk, Lesefehler, Docker antwortet nicht –, steht zusätzlich in der Warnmail. Hosts ohne Docker bleiben unberührt.

Ändert sich eine Datei, während `tar` sie liest (Exit-Code 1), ist das eine Warnung im Log. Ab Exit-Code 2 gilt das Archiv als fehlgeschlagen. Jedes Archiv und jeder Dump wird auf dem Ziel mit `zstd -t` zurückgelesen, bevor er seinen endgültigen Namen bekommt.

### SQLite und Volumes wiederherstellen

Neben den Dateien liegt je ein `restore.sh`. Beide prüfen jede Datei gegen ihre SHA-256-Prüfsumme, stellen Besitzer und Rechte her und ersetzen nie etwas Vorhandenes. Sie brauchen root, `zstd` und GNU `tar`. Zuerst Ordner und Volumes, dann SQLite, denn gedumpte Datenbanken fehlen in den Archiven.

```sh
# Probe, ohne Live-Daten zu berühren
ZIEL=/tmp/probe sh volumes/restore.sh             # nach /tmp/probe/<volume>/_data
ZIEL=/tmp/probe sh sqlite/restore.sh              # nach /tmp/probe/<pfad der quelle>

# Ernstfall: Container anhalten, alte Dateien samt -wal, -shm und -journal beiseitelegen
ZIEL=docker sh volumes/restore.sh app_data        # legt das Volume bei Bedarf mit seinen Labels an
ZIEL=/ sh sqlite/restore.sh /etc/app/data.db /var/lib/docker/volumes/app_data/_data/app.db
```

## Lokale MariaDB

Ob der Host selbst einen MariaDB-/MySQL-Server hat, prüft der Agent bei jedem Lauf und bei jedem Poll neu, wie bei PostgreSQL: Er zählt, wenn `/usr/sbin/mariadbd`, `/usr/sbin/mysqld` oder `/usr/libexec/mysqld` installiert ist oder ein `mariadbd`/`mysqld` im Mount-Namespace des Hosts läuft (Container-Prozesse zählen nicht). Ein installierter, aber gestoppter Server lässt den Lauf weiterhin fehlschlagen; ein deinstallierter wird nicht mehr gesichert, ohne dass der Lauf scheitert, und eine später installierte MariaDB wird ab dem nächsten Lauf mitgesichert. Das Portal übernimmt das Ergebnis aus dem Poll.

Nur für einen solchen Server braucht der Host Client-Programme: `mariadb` und `mariadb-dump`, ersatzweise `mysql` und `mysqldump`. Benutzer und Rechte exportiert nur MariaDBs eigenes Dump-Programm (`--system=users`); mit MySQLs `mysqldump` entfallen sie wie bei MySQL-Containern. Die Server-Pakete bringen den Client mit. Fehlt er bei einer lokalen MariaDB, installiert das Onboarding nur `mariadb-client` mit `--no-install-recommends --no-remove` aus den bereits eingerichteten Paketquellen – kein Server, kein zusätzliches Repository. Neben einem MySQL-Server installiert es nichts, weil `mariadb-client` dort den MySQL-Client ersetzen würde. Container und PostgreSQL brauchen auf dem Host keine Datenbankprogramme.

## MariaDB und MySQL in Docker

Die Schalter **MariaDB-Datenbanken** und **MariaDB-Benutzer und Rechte** einer Policy gelten auch für MariaDB- und MySQL-Server in Containern, unabhängig davon, ob der Host selbst eine MariaDB hat. Ein Container zählt, wenn seine Umgebung Variablen mit `MARIADB_` oder `MYSQL_` trägt, in ihm ein `mariadbd`- oder `mysqld`-Prozess läuft und er `mariadb-dump` oder `mysqldump` mitbringt. Anwendungscontainer, die nur `MYSQL_HOST` und Co. setzen, und reine Werkzeug-Images werden ignoriert.

- Verbindung: der Socket aus den Startoptionen des Servers bzw. seiner Konfiguration (`--socket=…`, per `my_print_defaults`), sonst `/run/mysqld/mysqld.sock`, `/var/run/mysqld/mysqld.sock` oder `/var/lib/mysql/mysql.sock`; ohne Socket TCP `127.0.0.1` an dem Port aus `--port=…`, sonst 3306.
- Anmeldung als `root`: das Passwort liest die Shell im Container aus `MARIADB_ROOT_PASSWORD`, `MYSQL_ROOT_PASSWORD` oder der Datei aus `MARIADB_ROOT_PASSWORD_FILE`/`MYSQL_ROOT_PASSWORD_FILE` und reicht es als `MYSQL_PWD` an den Client – nie auf einer Befehlszeile, nie im Log. Ohne Passwort versucht der Client die Socket-Anmeldung (`unix_socket`), die neuere MariaDB-Images für root erlauben.
- Format und Schalter sind dieselben wie bei der lokalen MariaDB, abgelegt unter `mariadb/docker_<container>/`: `system/users-and-grants.sql.zst` sowie je Datenbank `<name>/schema.sql.zst` und `<name>/data.sql.zst` bzw. `<name>/tables/` beim Tabellen-Fallback. Die lokale MariaDB bleibt unter `database/`. Benutzer und Rechte exportiert nur `mariadb-dump --system=users`; bei MySQL entfallen sie mit einem Hinweis im Bericht (`users_skipped_reason`).
- Bericht: Die Summen unter `mariadb` und die Klassifizierungen zählen Host und Container zusammen, `mariadb.instances` führt jeden Container mit Version und Verbindung. Ein Server, der die Anmeldung verweigert (etwa bei `MARIADB_RANDOM_ROOT_PASSWORD` ohne Passwort im Container), wird wie bei PostgreSQL ausgelassen und mit Grund und versuchtem Weg unter `mariadb.skipped_instances`, im Agentenlog und in der Warnmail genannt; Dateien und übrige Datenbanken werden trotzdem gesichert. Ein Container, der während des Laufs entfernt wird, wird ebenfalls wie bei PostgreSQL ausgelassen.

Wiederherstellen in einen Container, Schema vor Daten:

```sh
docker exec -i <container> sh -c 'export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb -uroot -e "CREATE DATABASE \`zieldatenbank\`"'
zstd -dc schema.sql.zst | docker exec -i <container> sh -c 'export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb -uroot zieldatenbank'
zstd -dc data.sql.zst   | docker exec -i <container> sh -c 'export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"; exec mariadb -uroot zieldatenbank'
```

Bei MySQL-Images `mysql` statt `mariadb` und `MYSQL_ROOT_PASSWORD` verwenden.

## Veränderung erkennen

Der Agent lässt jedes gestreamte Artefakt – Dateisystemarchive, Schemas, Datenbankdumps – auf dem Zielserver prüfsummieren, bevor es unter seinen endgültigen Namen wandert, und legt die Werte samt Gesamtfingerabdruck des Laufs in `manifest.json` ab. Das kostet einen warmen Lesevorgang auf dem Backupserver statt einer zweiten Übertragung, und ein Artefakt ohne gültige Prüfsumme wird gar nicht erst veröffentlicht.

Der Checker vergleicht deshalb zwei aufeinanderfolgende Läufe über ihre Fingerabdrücke und nicht mehr über die Byte-Größe. Gleich groß heißt nicht gleich: erst ein identischer SHA-256 belegt, dass sich am Inhalt nichts geändert hat. Das Volumen bleibt als Kennzahl erhalten.

Ein unveränderter Inhalt ist dabei kein Fehler. Die verglichene Größe stammt aus dem Quellvolumen, und das ist auf einem ruhigen Server zwischen zwei Läufen regelmäßig identisch – früher hat genau das reihenweise falsche Alarme erzeugt. Wer den Hinweis als Alarm behandeln möchte, aktiviert unter **Checker** die Option **Unveränderten Inhalt als Fehler werten**; sie greift ausschließlich bei zwei vorhandenen, identischen Prüfsummen. Läufe ohne Prüfsumme und Spiegelverzeichnisse lösen nie einen Alarm aus, sondern werden nur als solche ausgewiesen.

## Abgebrochene Läufe

Ein Host mit offenem Lauf bekommt keinen neuen Auftrag. Stirbt ein Agent mitten im Lauf, etwa durch einen Neustart der Quelle, würde das den Host dauerhaft sperren. RAVEN löst das auf zwei Wegen auf:

- Der Agent fragt das Portal nur ab, wenn er die Laufsperre hält. Kommt also eine Abfrage herein, läuft auf diesem Host nichts mehr. Das Portal schließt den offenen Lauf dann als fehlgeschlagen ab.
- Meldet sich ein Agent 48 Stunden lang gar nicht mehr, schließt das Portal den Lauf ebenfalls. Eine verspätete Meldung des Agenten überschreibt dieses Ergebnis.

Damit ein hängender Transfer die Laufsperre nicht festhält, bricht der Agent jeden einzelnen Stream nach 12 Stunden samt allen Teilprozessen ab.

## Server aus dem Portal entfernen

Ein Server bleibt in der Übersicht, solange sein Linux-Zielkonto besteht – der Bestandsimport beim Portalstart würde einen gelöschten Eintrag ohnehin wieder anlegen. Wurde das Konto auf dem Zielserver entfernt, meldet die Übersicht **Systemkonto fehlt** und zählt den Eintrag unter **Fehler**; auch der Checker meldet den Server als Fehler. Über **Entfernen** in der Zeile oder die Einstellungen des Servers lässt er sich dann dauerhaft löschen; entfernt werden Eintrag, Aufträge, Ereignisse, Laufprotokolle und Deployment-Tokens.

Das Home-Verzeichnis rührt RAVEN dabei nicht an. Sind dort noch Sicherungen abgelegt, weist das Portal darauf hin und die Daten bleiben liegen, bis sie bewusst entfernt werden; auch das tägliche Cleanup lässt sie in Ruhe. Der Checker meldet ein solches Home weiter als Fehler, bis das Konto in `backup-check.toml` unter `[monitor].ignore` steht oder die Daten entfernt sind. Mit dem Home verschwindet je nach Strategie beim nächsten Spiegellauf auch die Kopie auf den Spiegelservern.

## Benachrichtigungen

Ob eine Mail entsteht, entscheidet die Stelle, die sie auslöst. Empfänger sind in beiden Fällen die aktiven Portal-Benutzer mit hinterlegter Adresse und aktivierter Mailoption; ist SMTP abgeschaltet, versendet keine der beiden Seiten etwas.

Der Agent richtet sich nach der Policy des Servers. Dort lässt sich je Ereignis festlegen:

| Ereignis | Bedeutung | Standard |
| --- | --- | --- |
| Erfolgreiches Backup | Abschlussbericht mit Volumen, Dauer und Klassifizierungen | aktiv |
| Fehlgeschlagenes Backup | Phase, Fehlerklasse und Meldung des abgebrochenen Laufs | aktiv |
| Abgelehntes Backup | Der Agent hat einen Auftrag abgelehnt, weil das Intervall noch nicht abgelaufen war | aus |

Der zentrale Checker richtet sich nach den Einstellungen unter **Checker**:

| Ergebnis | Bedeutung | Standard |
| --- | --- | --- |
| Probleme | Alarm, sobald eine Prüfung von OK abweicht | aktiv |
| Wiederherstellung | Entwarnung, sobald ein gemeldetes Backup wieder aktuell ist | aktiv |
| Fehlerfreier Lauf | Vollständiger Bericht auch ohne Befund | aus |
| Erinnerungsabstand | Abstand, in dem ein weiterhin bestehendes Problem erneut gemeldet wird | 24 Stunden |
| Unveränderter Inhalt | Wertet zwei Läufe mit identischer Prüfsumme als Problem | aus |

Auch die Spiegelserver sind Teil dieser Prüfung, und zwar als eigene Einträge `MIRROR_<Name>`. Jeder aktive Spiegel gilt als Problem, wenn sein letzter Lauf fehlgeschlagen oder unterbrochen ist oder wenn der letzte Erfolg länger als das doppelte Intervall plus einen Tag zurückliegt.

Ein Force-Report versendet die Ergebnismail unabhängig von diesen Schaltern, ein Dry-Run versendet nie. Das Portal übergibt die Werte bei jedem Lauf; die Angaben in `backup-check.toml` greifen nur beim direkten Aufruf des Skripts.

### Updates und Wiederherstellung

Für ein Update zunächst den neuen Repository-Stand einspielen und `sudo bash install.sh` erneut ausführen. Das Skript ist idempotent, übernimmt vorhandene Einstellungswerte als Vorgaben, aktualisiert Python-Abhängigkeiten und startet den Dienst erst nach Konfiguration und Datenbankmigration neu.

Vorhandene Sicherungen werden nach folgendem Schema abgelegt:

- `/etc/backup-portal/config.toml.bak.<UTC-Zeitstempel>`
- `/etc/backup-portal/backup-check.toml.bak.<UTC-Zeitstempel>`
- `/var/lib/backup-portal/portal.db.bak.<UTC-Zeitstempel>`

Eine laufende Installation lässt sich auch ohne `install.sh` aktualisieren. `deploy/deploy.sh` überträgt den committeten und gepushten Stand, sichert vorher Programmdateien und Datenbank, startet den Dienst neu und setzt den vorherigen Stand zurück, falls `/readyz` nicht antwortet. Läuft gerade ein Backup, Spiegel, Checker oder Cleanup, bricht das Skript ab. Von beiden Sicherungen bleiben die letzten fünf erhalten. Jedes Deployment schreibt eine `build.json` neben die Programmdateien: Version aus der Datei `VERSION` (von Hand erhöhen), Buildnummer als Anzahl der Commits auf `master` und den Commit-Hash. Das Portal zeigt sie dezent auf der Anmeldeseite und in der Seitenleiste unter dem Benutzernamen; `/readyz` meldet sie ebenfalls.

```bash
RAVEN_SSH_TARGET=root@backup.example.com RAVEN_SSH_KEY=~/.ssh/raven deploy/deploy.sh
```

Bei einem Fehler zuerst `journalctl -u raven` und `/readyz` prüfen. Eine Datenbankwiederherstellung darf nur bei gestopptem Portal erfolgen. Dabei die aktuelle Datenbank zunächst separat sichern, anschließend das gewünschte Zeitstempel-Backup nach `portal.db` kopieren, Eigentümer `root:root` und Modus `0600` setzen und den Dienst wieder starten.
