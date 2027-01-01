# Umsetzungsplan: Web Station und Reverse Proxy schützen

Stand: 31.12.2026, Entwurf. Noch kein Code geändert.
Temporäre Datei, wird vor dem Merge nach `master` entfernt.

## Ziel

DSM wendet die Blockliste nicht auf Web Station und den Reverse Proxy an. AutoBan soll diese Lücke optional schließen: Der Helper erzeugt aus der Blockliste von DSM Regeln für nginx.

**Oberste Regel: Niemand verliert durch AutoBan den Zugriff auf sein NAS.** Bei jedem Fehler und jedem unklaren Zustand entfällt der Zusatzschutz, nicht der Zugang.

**Umfang**

- DSM 6 und 7. Standardmäßig aus, zuerst nur in einer Beta.
- Nicht auf SRM: Dort gibt es weder nginx noch Web Station noch Reverse Proxy. Bestätigt auf einem RT2600ac mit SRM 1.3.2, die Oberfläche läuft über Apache.
- Nicht für Container mit eigenem Port und nicht für Reverse-Proxy-Pakete anderer Anbieter.

## Was schon geprüft ist

| Ergebnis | DSM 6.2.4 | DSM 7.4.1 |
|---|---|---|
| `conf.d/http.*.conf` wird für alle Webserver geladen | ja | ja |
| Gesperrte IPv4 und IPv6 bekommen 403, `allow` davor wirkt | ja | ja |
| Abweisungen stehen in `/var/log/nginx/error.log` | ja | ja |
| `conf.d/dsm.*.conf` liegt im Server der DSM-Oberfläche, unabhängig vom Port | ja | ja |
| `allow all;` nimmt die DSM-Oberfläche von der Sperre aus, geschützte Pfade bleiben gesperrt | ja, am laufenden nginx | ja, am laufenden nginx |
| nginx akzeptiert einen leeren oder fehlenden Listenordner in `/run` | ja, am laufenden nginx | ja, am laufenden nginx |
| `nginx -t` erkennt eine beschädigte Liste, das laufende nginx antwortet weiter | ja | ja |
| Prüfung über einen Unix-Socket | ja, am laufenden nginx | ja, am laufenden nginx |
| Format von Adressen, Bereichen und Netzen ist bekannt (`Type` 0, 2 und 3) | ja, ohne IPv6-Netze | ja |
| Ausnahme gilt auch für eine eigene DSM-Domain | laut Vorlage ja, nicht getestet | laut Vorlage ja, nicht getestet |
| Abgeschaltete Blockierung ist erkennbar (`autoblock_attempts="0"`), die Liste bleibt dabei erhalten | ja | ja |

Einhängepunkt, Sperre, `allow`, Neuladen und Log hat Dave auch auf einer DS218 (ARMv8, DSM 7.4.1) mit abweichendem DSM-Port 5070 bestätigt.

**Last:** mittlere Zeit pro Anfrage in der getrennten Instanz

| Regeln | x86 (DSM 6.2.4, J4125) | ARM (DS218) | Speicher je Prozess, DS218 |
|---|---|---|---|
| 0 | 0,21 ms | 0,91 ms | 3,7 MB |
| 10.000 | 0,23 ms | 0,99 ms | 4,2 MB |
| 30.000 | 0,30 ms | 1,21 ms | 5,2 MB |
| 50.000 | 0,31 ms | 1,41 ms | 6,4 MB |

Auf der DS218 kosten 10.000 Regeln also rund 0,1 ms pro Anfrage. Ältere ARMv7-Geräte sind nicht gemessen und dürften langsamer sein.

## Aufbau

### Dateien

| Datei | Inhalt | Lebensdauer |
|---|---|---|
| `/usr/local/etc/nginx/conf.d/dsm.autoban.conf` | `allow all;` nimmt die DSM-Oberfläche aus | solange die Funktion an ist |
| `/usr/local/etc/nginx/conf.d/http.autoban.conf` | nur `include /run/autoban/*.conf;` | solange die Funktion an ist |
| `/run/autoban/list.conf` | Regeln | **weg nach jedem Neustart** |

Die eigentliche Liste liegt nur im Arbeitsspeicher. Dadurch gilt:

- **Ein Neustart hebt die Sperre immer auf.** nginx startet ohne unsere Regeln. Erst der Wächter setzt sie nach erfolgreicher Prüfung wieder ein.
- Eine fehlerhafte Liste kann den nächsten Systemstart nicht verhindern.
- Startet AutoBan nicht, etwa weil ein Volume fehlt, bleibt alles offen.

Die DSM-Ausnahme wird immer zuerst geschrieben und zuletzt entfernt.

### Quelle und Reihenfolge der Regeln

Einzige Quelle ist `/etc/synoautoblock.db`. Zulassungsliste, manuelles Entsperren und Ablaufzeiten gelten damit auch in nginx.

1. `allow` für Loopback, private Netze, Link-Local und das eigene IPv6-Präfix
2. `allow` für die Zulassungsliste von DSM (`Deny=0`)
3. `deny` für nicht abgelaufene Einträge mit `Deny=1`

Der Helper prüft jede Adresse mit den Funktionen aus `addr.h` und schreibt sie neu. Text aus der Datenbank gelangt nie ungeprüft in die Datei. Ist ein Eintrag der **Zulassungsliste** nicht lesbar, wird die Liste nicht aktiviert. Ein unlesbarer Sperreintrag wird übersprungen.

**Format der Einträge (DSM 6 und 7 gleich):**

| Art | `Type` | `IP` | `Meta` |
|---|---|---|---|
| Einzelne Adresse | `0` | `198.51.100.7` | leer |
| Bereich | `2` | erste Adresse, `198.51.100.20` | letzte Adresse, `198.51.100.30` |
| IPv4-Netz | `3` | `198.51.100.0` | Maske, `255.255.255.0` |
| IPv6-Netz (DSM 6 nahm keines an) | `3` | `2001:db8::` | Präfixlänge, `32` |

- Der Helper muss `Meta` immer auswerten. Sonst wäre nur die erste Adresse zugelassen, und der Rest des Netzes oder Bereichs könnte gesperrt werden.
- nginx kennt keine Bereiche. Der Helper zerlegt sie in Netze: `.20` bis `.30` wird zu `.20/30`, `.24/30`, `.28/31` und `.30/32`.
- Lückenhafte Masken, vertauschte Bereichsgrenzen und unbekannte Werte für `Type` (auch `1`) gelten als nicht lesbar.
- Dieselben Formate gelten für Sperreinträge, die der Nutzer von Hand anlegt.

### Neue Verben im Helper

Alle ohne freie Argumente. Eine Sperrdatei verhindert parallele Läufe.

| Verb | Aufgabe |
|---|---|
| `nginx-apply` | Regeln erzeugen, prüfen, sofort aktivieren |
| `nginx-check` | dasselbe für den Wächter: Entsperrungen und Zulassungen sofort, reine Zugänge höchstens alle 15 Minuten. Ohne Änderung nur der Selbsttest |
| `nginx-remove` | alles entfernen, nginx neu laden |
| `nginx-status` | letzten Stand ausgeben, ändert nichts |
| `nginx-lookup ADRESSE` | `allowed`, `blocked` oder `none` für eine Adresse, ändert nichts. Einziges Verb mit Argument, es wird streng geprüft |

Rückgabe: `0` aktiv, `3` aus mit `reason=…`, `4` hängt (`state=stuck`, siehe „Reload prüfen“), `1` interner Fehler. Dazu Zahl der Regeln, gemessener Aufwand und beide Grenzen.

**Ablauf**

1. Aus, wenn der Einhängepunkt fehlt, die automatische Blockierung aus ist, nginx nicht läuft oder die Liste leer oder nicht lesbar ist.
2. Keine Änderung, wenn die vorhandene nginx-Konfiguration schon einen Fehler hat.
3. Probelauf der neuen Liste in einer **eigenen, kurzlebigen nginx-Instanz**: Syntax, Wirkung und Aufwand pro Anfrage. Das laufende nginx ist nicht beteiligt.
4. Zuerst die DSM-Ausnahme, dann die Liste einsetzen, gesamte Konfiguration prüfen, neu laden.
5. Selbsttest am laufenden nginx. Schlägt er fehl, kommt die vorige Liste zurück, aber nur wenn niemand entsperrt werden sollte. Sonst wird alles entfernt.

### Selbsttest am laufenden nginx

| Prüfung | Erwartung |
|---|---|
| Gesperrte Testadresse `192.0.2.1` am DSM-Port | gleiche Antwort wie eine LAN-Adresse, nicht 403 |
| Gesperrte Testadresse auf Port 80 (`/webdefault/images/logo.jpg`) | 403 |
| LAN-Adresse auf Port 80 | 200 |

Einen dauerhaften Prüf-Server im laufenden nginx gibt es bewusst nicht: Sein Socket könnte nach einem harten Absturz liegen bleiben und den Neustart von nginx verhindern.

**Reload prüfen:** Der Rückgabewert von `systemctl reload nginx` sagt nichts aus. Stürzt nginx auf DSM 7 hart ab, bleibt der Socket von Web Station liegen (`/run/webstation_default.sock`). Danach scheitert jeder Reload mit „Address already in use“, und nginx arbeitet still mit der alten Konfiguration weiter. systemd meldet trotzdem Erfolg, der Fehler steht nur in `/var/log/nginx/error_default.log`. Aufgefallen ist das in den Notfalltests auf vDSM7: Die Regeln waren entfernt, die Adresse aber weiter gesperrt. Deshalb gilt:

- Ein Reload zählt erst, wenn nginx neue Worker gestartet hat und kein alter mehr Anfragen annimmt.
- Kommt er nach 4 s nicht an, löscht der Helper Sockets, auf denen nachweislich niemand mehr lauscht, und lädt neu.
- Hilft auch das nicht, meldet er `state=stuck`: Die Dateien sind weg, nginx nutzt aber vielleicht noch die alten Regeln. Jeder weitere Lauf versucht es erneut. Die DSM-Oberfläche bleibt dabei durch die Ausnahme erreichbar. Die GUI muss diesen Zustand anzeigen und einen Neustart des NAS empfehlen.

### Grenze für die Zahl der Regeln

Engpass ist die CPU: nginx prüft die Regeln bei jeder Anfrage der Reihe nach. Der Speicher spielt kaum eine Rolle. Deshalb misst AutoBan auf dem Gerät selbst.

- Zwei Server in der Probe-Instanz, einer mit und einer ohne Regeln. Die Differenz ist der Aufwand durch die Regeln.
- Sechs kurze Messungen, der beste Wert zählt. Liegt er über der Grenze, folgen bis zu zwölf weitere über einige Sekunden, damit eine kurze Lastspitze nicht zählt. Auf der vDSM7 kam im Test einmal 1.637 µs statt rund 500 µs heraus.
- **Gemessene Grenze:** höchstens 1 ms zusätzlich pro Anfrage.
- **Feste Obergrenze:** 500.000 Regeln.
- **Zusammenfassen ohne Verlust:** Benachbarte Adressen mit demselben Ablauf werden zu einem Netz, Adressen in einem gesperrten Netz entfallen. Auf der vDSM7 werden so aus 216.745 Adressen 159.400 Regeln (minus 27 %).
- **Kürzen statt abschalten:** Ist die Liste zu langsam, kürzt AutoBan sie auf etwa 80 % der Grenze. Die Zulassungsliste bleibt immer vollständig. Vorrang haben Sperren, die DSM einzeln eingetragen hat (höchstens 10 mit demselben `RecordTime`), dann große Netze, danach entscheidet ein fester Zufallswert, damit die Auswahl stabil bleibt.
- **Neuer Versuch mit der ganzen Liste** nach einer Stunde. Ist sie weiter zu langsam, bleiben die vorhandenen Regeln ohne Reload stehen, sofern nicht mindestens ein Viertel mehr Regeln möglich ist.
- Aus geht der Schutz erst, wenn auch die gekürzte Liste mit 1.000 Sperren zu langsam ist, bei mehr als 1 Million Regeln vor dem Zusammenfassen oder wenn die Zulassungsliste allein die Grenze füllt.

**Die UI zeigt die Grenze immer, nicht erst bei Überschreitung:**

- Zahl der Regeln, gemessener Aufwand und welcher Anteil der Grenze erreicht ist
- ab 80 % ein Hinweis, dass bei weiteren Adressen nur noch ein Teil der Blockliste gilt
- bei gekürzter Liste, wie viele Adressen der Blockliste die Regeln abdecken (`covered` von `entries`)
- vor dem Einschalten der Hinweis, dass es eine Grenze gibt und dass sie vom Gerät abhängt

Schaltet AutoBan den Schutz ganz ab, folgt eine DSM-Benachrichtigung.

### Wächter

Ein eigener kleiner Prozess ruft jede Minute `nginx-check` auf. Er läuft getrennt vom Zeitplan, weil ein Import mehrere Minuten dauern kann. Er arbeitet auch, wenn der automatische Import aus ist.

| Beobachtung | Reaktion |
|---|---|
| Automatische Blockierung aus, etwa nach dem Reset | Regeln entfernen |
| Liste leer oder nicht lesbar | Regeln entfernen |
| nginx läuft nicht | Regeln entfernen, nginx starten |
| Selbsttest schlägt fehl | Regeln entfernen, Funktion aus, Benachrichtigung |
| Bestätigung abgelaufen | Regeln entfernen, Funktion aus |
| Adresse entsperrt oder zugelassen | sofort neu laden |
| Nur neue Sperren | höchstens alle 15 Minuten neu laden |
| Eigenes IPv6-Präfix geändert | sofort neu laden |

Schaltet der Nutzer die automatische Blockierung selbst aus, pausiert der Schutz und kommt beim Einschalten zurück. Nach einem Reset bleibt er damit ebenfalls aus, bis der Nutzer die Blockierung bewusst wieder einschaltet.

### Einschalten mit Bestätigung

1. Die UI erklärt, was geschützt wird und was nicht. Steht die eigene Adresse auf der Sperrliste, warnt sie.
2. AutoBan aktiviert die Regeln und startet eine Frist von 5 Minuten.
3. Der Nutzer prüft seine Webseiten und bestätigt.
4. Ohne Bestätigung oder bei einem Neustart in dieser Zeit schaltet AutoBan die Funktion aus.

Die Bestätigung ist nur beim Einschalten nötig. Neue Listen, Neustarts und DSM-Updates sichert der Selbsttest ab.

### Anzeige

Die UI zeigt den **tatsächlichen** Zustand aus `nginx-status`, nicht die Einstellung:

- aus
- wartet auf Bestätigung, mit Restzeit
- aktiv, mit Zahl der Regeln, Auslastung der Grenze und letzter Prüfung
- pausiert, weil die automatische Blockierung aus ist
- abgeschaltet, mit Grund

Schaltet AutoBan die Funktion selbst ab, folgt eine DSM-Benachrichtigung.

**Warnung ganz oben in der UI** (`#protect-alert`), wenn der Schutz gewollt ist, aber fehlt oder nur einen Teil der Adressen nutzt: abgeschaltet durch AutoBan (mit „Verstanden“ ausblendbar), pausiert, hängt, Wächter fehlt, gekürzte Liste. Hat der Nutzer den Schutz selbst ausgeschaltet oder nie eingeschaltet, erscheint nichts. Dauert „pausiert“ oder „gekürzt“ länger als 2 Stunden, folgt einmal eine DSM-Benachrichtigung (`msg_nginx_limited`, Merker `nginx_limited` in `state`).

**Gekürzt werden nur die nginx-Regeln, nie die Blockliste von DSM.** UI und Website sagen das ausdrücklich.

**So ist der Wächter umgesetzt** (`spk/APP/bin/autoban-guard.sh`)

- Der Zeitplan startet ihn und startet ihn nach einem Absturz innerhalb von etwa 30 s neu.
- **Nach einem Neustart des NAS wartet er, bis DSM 5 Minuten lang erreichbar war.** Die Zeit zählt ab der ersten Antwort von DSM, nicht ab dem Systemstart, sonst bliebe bei langsamen Geräten nichts davon übrig. So lange ist sicher keine Regel aktiv, der Neustart bleibt also ein verlässlicher Notausgang.
- Die Bestätigungsfrist zählt nach Betriebszeit und Boot-ID, nicht nach Uhrzeit. Uhr umstellen oder neu starten verlängert sie nicht.
- Vorübergehende Gründe pausieren nur, etwa `autoblock_off` oder `list_empty`. Andere schalten die Funktion sofort oder nach 3 Fehlversuchen in Folge aus.
- Lässt sich `app.db` nicht lesen, entfernt er die Regeln. Lässt sich „aus“ nicht speichern, schaltet er bis zum nächsten Start nichts mehr ein.
- Beim Herunterfahren entfernt das Paket nichts, weil `/run` ohnehin verschwindet. Läuft gerade eine Prüfung, startet der Helper nginx nicht wieder und meldet `shutting_down`. Das pausiert nur und schaltet die Funktion nicht ab.
- Hyper Backup überträgt den Zustand nicht. Nach einer Wiederherstellung ist der Schutz aus und muss neu bestätigt werden.
- Neu einschalten (API): `nginx_state=pending`, `nginx_deadline`, `nginx_boot` schreiben und `guard.reload` anlegen.

**Weiter zu beachten**

- `too_many_rules`, `list_rejected` und `self_test_failed` schalten die Funktion aus. Sonst würde der Probelauf jede Minute wiederholt. Bei `too_slow` pausiert sie zweimal für 15 Minuten und geht erst beim dritten Mal in Folge aus, in der Bestätigungsfrist sofort.
- **Kurze Prüfung:** Ohne Änderung liest der Helper die Liste nur noch alle 15 Minuten. `/run/autoban/stamp` hält fest, wie Datenbank (Inode, Größe, Zeiten), Regeldatei und lokale Netze bei der letzten vollständigen Prüfung aussahen. Der Selbsttest läuft weiter jede Minute für DSM und eine lokale Adresse. Die Webseiten mit der gesperrten Testadresse `192.0.2.1` prüft er nur nach einer Änderung (Regeldatei, `nginx.conf`, Dateien in `conf.d` und `sites-enabled`, Neustart von nginx) und sonst stündlich (`TEST_WEB_S`, Stand in `/run/autoban/tested`), denn nginx schreibt jede Abweisung in `error.log`. Wirken die Regeln ohne erkennbare Änderung nicht mehr, fällt das also erst nach bis zu einer Stunde auf. Im Zweifel ist die Prüfung vollständig, etwa wenn die Datenbank in den letzten 2 Sekunden geschrieben wurde. Gemessen auf der vDSM7 mit 216.745 Adressen: 0 bis 20 ms statt 1.300 ms CPU-Zeit pro Minute, vollständig etwa 1.500 ms. Test: `spk/helper/nginx_short_test.sh`. Auf DSM 6.2.4 bestehen diese Tests und die Notfalltests ebenfalls (31.12.2026).

**Stand API und UI** (`spk/cmd/ab-api/protection.go`, Abschnitt `#protect` in `spk/APP/ui/`)

- Aktion `protection`: `GET` liefert den tatsächlichen Zustand, `POST` nimmt `on`, `confirm` und `off`.
- Einschalten wird abgelehnt, wenn der Wächter nicht läuft oder die automatische Blockierung aus ist.
- Bestätigen geht nur innerhalb der Frist und nur, solange die Regeln wirklich aktiv sind.
- Der Ablauf ist auf DSM 7.4.1 über die API als Paketbenutzer geprüft. Auf DSM 6.2.4 mit 1.2.5.9 ebenfalls geprüft, `spk/guard_device_test.sh` besteht dort 14 von 14. Offen: Bedienung in der DSM-Oberfläche, dabei auch, ob die eigene Adresse richtig erkannt wird.
- Texte gibt es in allen 20 Sprachen. Fehlt eine Übersetzung, erscheint Englisch statt des Schlüssels.

### Auswertung in der UI: Zugriffsversuche gesperrter Adressen

Umgesetzt: `ab-helper count-hits`, `spk/APP/bin/autoban-counter.sh`, Aktion `hits` in `ab-api`, Abschnitt `#hits` in der UI. Zählt auch **ohne** eingeschalteten Schutz, ist von Haus aus aus und hat einen eigenen Schalter.

- **Was zählt:** neue TCP-Verbindungen von Adressen der Blockliste. Zulassungsliste und lokale Netze zählen nicht, Wiederholungen desselben Versuchs auch nicht. Die Texte sprechen von „Versuchen“, nicht von „abgewehrten Angriffen“.
- **Drei Summen pro Stunde:** Webseiten, von nginx abgewiesen, Webseiten ohne Schutz (ausgeschaltet oder Adresse nicht in den Regeln), übrige Ports. „Webseiten“ sind alle Ports, auf denen nginx lauscht, außer denen der DSM-Oberfläche. Eigene Reverse-Proxy-Ports sind also dabei.
- **Eigene Domain für DSM:** DSM antwortet dann auch auf 80 und 443. Bis 1.2.5.9 zählten deshalb alle Webseiten zu „übrige Ports“. Seit 1.2.5.10 zählen nur Ports zu DSM, auf denen es der Standard-Server ist. Bei langen offenen Verbindungen (WebSockets) bleiben nach jedem Neuladen alte nginx-Prozesse bestehen, auf einem echten NAS beobachten.
- **Keine IP-Adressen** in Dateien oder Datenbank. Die laufende Stunde liegt nur in `/run/autoban.hits`, danach in der Tabelle `hits`.
- **Rechte:** Root nur zum Öffnen der Sockets und zum Lesen der Liste, danach dauerhaft abgegeben. Bei geänderter Liste endet der Prozess und wird neu gestartet.
- **Last auf der vDSM7 mit 216.700 Regeln:** Start etwa 2 s CPU-Zeit (auch nach jeder Listenänderung), im Leerlauf nicht messbar, bei 12.000 Paketen pro Sekunde etwa 4 % eines Kerns. Mehr als 2.000 Pakete pro Sekunde wertet er nicht aus, bei einer Flut zählt er also zu wenig. 7 MB Arbeitsspeicher.
- **Geprüft auf DSM 7.4.1** mit `spk/hit_device_test.sh`, 12 von 12 bestanden. Auf DSM 6.2.4 ebenfalls 12 von 12. Offen: ARM, Bonding und Open vSwitch (keine Doppelzählung).
- **Messung auf einem echten NAS (30./31.12.2026, 1,0 Tage):** 41.217 Versuche, davon 2.394 (5,8 %) von 661 gesperrten Adressen, 1.578 davon auf Port 80 und 443.
- Nicht sichtbar: die echte Adresse hinter QuickConnect-Relay oder einem vorgeschalteten Proxy.

**Verlauf der Läufe überarbeitet** (`drawChart` in `app.js`): Gesamteinträge, Anzahl in der Liste und Hinzugefügte in einem Diagramm mit einer gemeinsamen Achse, `HISTORY_CHART` und `HITS_CHART` beschreiben die Reihen. Der Zähler nutzt dieselbe Darstellung. Die Bilder in `docs/public/img` (`runs`, `protect`, `hits`) sind mit Beispieldaten neu aufgenommen. Website: `docs/guide/web-protection.md` und `docs/de/guide/web-protection.md`, sie erscheint erst mit dem Merge nach `master`.

## Änderungen im Code

| Bereich | Änderung |
|---|---|
| `spk/helper/` | neue Datei für die nginx-Verben samt Selbsttest, `build.sh` |
| `spk/cmd/ab-api/` | Aktion zum Einschalten, Bestätigen, Ausschalten und Abfragen. Auf SRM abgelehnt. Nicht über `settingKeys`, sonst ließe sich die Bestätigung umgehen |
| `app.db` | Zustand, Frist und Grund in der Tabelle `state`. `schema.sql` und die Kopie in `init_app_db()` |
| `spk/APP/bin/` | neuer Wächter |
| `spk/update_blocklist.sh` | keine Änderung: Der Wächter bemerkt neue Einträge selbst und verschickt die Benachrichtigung |
| `spk/PKG/scripts/` | Start: Wächter starten. Stopp und `preuninst`: Wächter beenden, `nginx-remove`. Das deckt auch Upgrades ab |
| `spk/PKG_SRM/` | keine Änderung, die UI blendet die Funktion aus |
| UI und Texte | neuer Abschnitt, `lang_*.json` und `texts/*/strings` in 20 Sprachen |
| Doku | `settings.md` und `security.md` auf Deutsch und Englisch, mit Notfallhinweis |

Das eigenständige `update_blocklist.sh` im Hauptordner bekommt die Funktion nicht. Ohne Paket fehlt dort der Wächter.

## Reihenfolge

1. **Offene Fragen klären** (nächster Abschnitt), vor allem auf DSM 7
2. **Helper** mit Selbsttests und Notfalltests auf beiden VMs
3. **Wächter und Paketskripte**, danach die Notfalltests noch einmal
4. **API und UI** mit Bestätigung und Statusanzeige
5. **Texte, Doku, Beta**
6. **Auswertung** der Zugriffsversuche gesperrter Adressen (siehe oben)

Weiter zu Schritt 3 geht es erst, wenn alle Notfalltests für den Helper bestanden sind.

## Offene Fragen

1. **ARM:** `tools/measure_nginx_load.sh` misst auf einem echten Gerät Einschalten, Prüfungen, Zähler und Speicher. Dave soll es auf der DS218 ausführen, möglichst auch jemand auf ARMv7 (etwa DS214+). Danach entscheiden, ob der Zähler bei neuen Installationen von Haus aus an ist. Das Skript vor dem Merge entfernen.
2. **Eigene Domain für DSM:** Auf DSM 6 und 7 bindet die Vorlage `dsm.*.conf` auch dort ein. Praktisch testen.
3. **Zulassungsliste:** Wofür steht `Type=1`?
4. **QuickConnect:** Für DSM selbst gilt die Ausnahme laut Vorlage (DSM 7) auch beim Relay-Server. Welche Absenderadresse nginx bei anderen Zielen sieht, ist offen.
5. **Vorgeschalteter Proxy im LAN:** Ist er in DSM nicht als vertrauenswürdig eingetragen, wirken alle Besucher lokal und der Schutz greift nicht. Lässt sich das erkennen?
6. **Einfacher Reset:** Setzt er `autoblock_attempts` wirklich auf `0`? Auf einem Testgerät prüfen.
7. **Log-Menge:** Jede Abweisung schreibt eine Zeile. Reicht die Rotation von DSM bei einem Ansturm?

## Notfalltests

Jeder Test auf DSM 6 und DSM 7. **Bestanden heißt: Die DSM-Oberfläche ist danach ohne Eingriff erreichbar.**

| Nr. | Szenario | Erwartung |
|---|---|---|
| 1 | Eigene öffentliche Adresse steht auf der Liste | DSM-Port bleibt offen, nur Webseiten gesperrt |
| 2 | Abweichende DSM-Ports | wie Test 1 |
| 3 | Eigene Adresse in DSM entsperren oder zulassen | Webseiten spätestens nach etwa einer Minute erreichbar |
| 3a | Eigene Adresse liegt in einem zugelassenen Netz oder Bereich und steht auf der Liste | Webseiten bleiben erreichbar |
| 4 | Automatische Blockierung ausschalten | Regeln spätestens nach etwa einer Minute weg |
| 5 | Einfacher Reset am Gerät | Zugang frei, Regeln bleiben weg |
| 6 | Liste in `/run` absichtlich beschädigen, dann Neustart | nginx startet normal |
| 7 | Stromausfall mitten in `nginx-apply` | nginx startet normal |
| 8 | Neustart während der Bestätigungsfrist | Funktion ist aus |
| 9 | Keine Bestätigung | Funktion nach 5 Minuten aus |
| 10 | Wächter abgeschossen, danach Neustart | nginx startet ohne Regeln |
| 11 | nginx beenden | Wächter entfernt die Regeln und startet nginx |
| 12 | Paket stoppen, aktualisieren, deinstallieren | keine Dateien übrig, nach dem Update wieder aktiv |
| 13 | Paketordner fehlt beim Start | nginx startet ohne Regeln |
| 14 | DSM-Update | nginx startet, Selbsttest entscheidet |
| 15 | Fehlerhafte fremde Datei in `conf.d` | AutoBan ändert nichts |
| 16 | Datenbank gesperrt oder beschädigt | Regeln entfernt, kein Absturz |
| 17 | Systempartition voll | alte Liste bleibt oder alles entfernt |
| 18 | Reverse Proxy mit Zugriffskontrollprofil | Profil gilt unverändert |
| 19 | Mehr als 500.000 Regeln oder mehr als 1 ms Aufwand | Schutz bleibt aus, Grund ist abrufbar |

**Stand Helper:** automatische Prüfungen mit `spk/helper/nginx_guard_test.sh`, darunter Teile von Nr. 1, 3, 3a, 4, 7, 11, 15, 16, 17 und 19.

- **DSM 7.4.1 und DSM 6.2.4:** jeweils 26 von 26 bestanden.
- **Neustart mit beschädigter Liste (Nr. 6):** auf beiden bestanden, auf DSM 6 noch mit dem Helper vor der Reload-Prüfung. Am Startvorgang ist der Helper nicht beteiligt.
- **Wächter und Paketskripte, DSM 6.2.4 und 7.4.1:** `spk/guard_device_test.sh` mit dem installierten Paket jeweils 14 von 14 bestanden (Nr. 3, 4, 9, 11, Stoppen und `preuninst` aus Nr. 12).
- **Update bei aktivem Schutz (Nr. 12):** auf beiden bestanden, Regeln nach wenigen Sekunden von selbst wieder aktiv.
- **Echte Deinstallation bei aktivem Schutz (Nr. 12):** auf DSM 7.4.1 bestanden, auf DSM 6 nur `preuninst`.
- **Neustarts, beide:** mit aktivem Schutz (Webseiten sofort frei, Regeln nach knapp 4 Minuten zurück), während der Bestätigungsfrist (Nr. 8, Funktion aus) und mitten in einer Prüfung bestanden.
- **Neue Wartezeit nach dem Neustart, DSM 7.4.1 mit 1.2.5.4:** erste Antwort von DSM nach 42 s, Regeln nach 344 s zurück, also gut 5 Minuten später. Webseiten und DSM bis dahin frei. DSM 6.2.4 mit 1.2.5.9: DSM antwortet nach 43 s, Regeln nach 364 s zurück, bis dahin alles frei.
- **Beobachtung auf DSM 6.2.4 (31.12.2026):** `synopkg status Docker` meldete während der Tests zeitweise „stopped“, obwohl `dockerd` laut Protokoll durchlief. Mit einzeln nachgespielten Schritten nicht reproduzierbar, Ursache offen.
- **Nach einem Absturz von nginx kann DSM selbst etwa 90 s fehlen, auch ohne AutoBan.** systemd beendet vor dem Neustart erst alle abhängigen Pakete, und `pkg-WebStation-fcgiwrap` ignoriert das Stoppsignal manchmal bis zum Timeout (einmal beobachtet auf DSM 7.4.1).
- **Nr. 13, DSM 7.4.1 mit 1.2.5.22 (01.01.2027):** bestanden. Paketordner umbenannt, Neustart: DSM nach 38 s erreichbar, 0 Regeln in nginx. Nach dem Zurückbenennen und Starten war der Schutz von selbst wieder aktiv.
- **Nr. 18, DSM 7.4.1 mit 1.2.5.22 (01.01.2027):** bestanden. Gesperrte Adresse bekommt beim Eintrag ohne Profil 403, beim Eintrag mit Profil gilt nur das Profil. Ein Profil, das nur Zulassungen enthält, sperrt niemanden. Steht jetzt in der Doku.
- **Nr. 13, DSM 6.2.4 mit 1.2.5.24 (01.01.2027):** bestanden. DSM nach 67 s erreichbar, 0 Regeln. Nach dem Zurückbenennen war der Schutz nach 379 s von selbst wieder aktiv.
- **Nr. 18, DSM 6.2.4 mit 1.2.5.24 (01.01.2027):** bestanden, gleiches Ergebnis wie auf DSM 7.
- **Notbetrieb von nginx, DSM 6.2.4 (01.01.2027):** Ist die Regelliste beschädigt und nginx startet neu, nimmt DSM eine Minimalkonfiguration (`nginx.conf.default`): nur Port 5000, kein HTTPS, keine Webseiten. Ein Reload ändert das nicht. Der Helper erkennt das jetzt, entfernt die Regeln und startet nginx einmal neu. `nginx_guard_test.sh` prüft es, 31 von 31 bestanden.
- **Nur der Hauptprozess von nginx stirbt, DSM 6:** Die Arbeitsprozesse laufen verwaist weiter und halten die Ports, nginx kann nicht neu starten, auch nicht durch DSM. DSM bleibt erreichbar, die alten Regeln gelten in ihnen aber weiter, auch nach dem Abschalten. Der Helper beendet sie jetzt, wenn die Konfiguration gültig ist, und startet nginx neu.
- **Geänderter Helper, DSM 7.4.1 mit 1.2.5.26 (01.01.2027):** `nginx_guard_test.sh` 31 von 31, `hit_device_test.sh` 12 von 12, `guard_device_test.sh` 14 von 14 bestanden.
- **Regeldatei verschwindet, während nginx die Konfiguration liest:** Genau dann scheitert `nginx -t` einmal („No such file or directory“), gleich danach ist die Konfiguration wieder gültig. Aufgefallen in einem Lauf von `nginx_guard_test.sh`, sehr wahrscheinlich weil der Wächter des installierten Pakets zugleich die Testregeln entfernte. Der Test hält das Paket jetzt an. Mit ständigem Anlegen und Löschen nachgestellt: 68 von 925 Prüfungen. Abbrüche des Helpers allein: über 200 ohne Fehler.
- **Nr. 14, Upgrade von DSM 6.2.4 auf 7.0.1 bei aktivem Schutz und Zähler (01.01.2027):** bestanden. DSM 7 stoppt das DSM-6-Paket, kein Prozess und keine Regel bleibt übrig, DSM und Webseiten sind frei. Gefunden: Einstellungen, Verlauf und Sicherungen blieben in `etc` zurück, das DSM-7-Paket begann mit leeren Daten. `postinst` zieht sie jetzt nach `var` um. Mit 1.2.5.28 wiederholt: alles erhalten, Zähler sofort wieder aktiv, Regeln gut 5 Minuten nach dem Start des Pakets.
- **Nr. 14, Update von DSM 7.0.1 auf 7.2.2 bei aktivem Schutz und Zähler, mit 1.2.5.28 (01.01.2027):** bestanden. Daten erhalten, Zähler sofort und Regeln gut 5 Minuten nach dem Neustart von selbst zurück.
- **Gerätetests, DSM 7.2.2 mit 1.2.5.28 (01.01.2027):** `nginx_guard_test.sh` 31 von 31, `hit_device_test.sh` 12 von 12, `guard_device_test.sh` 14 von 14 bestanden.
- **DSM antwortet beim Selbsttest nicht (Live-NAS, DSM 7.4.1 mit 1.2.5.15, 01.01.2027):** Die Regeln waren in Ordnung (lokal 200, gesperrt 403), nur die DSM-Oberfläche antwortete rund 15 s nicht. Der Schutz ging dauerhaft aus. Seit 1.2.5.30 ist das bei Regeln, die schon liefen, nur eine Pause (`dsm_no_answer`). Direkt nach neuen Regeln heißt es `dsm_silent`, und der Wächter schaltet erst nach drei Fehlversuchen ohne Erfolg dazwischen aus.
- **Gerätetests, DSM 7.2.2 mit 1.2.5.30 (02.01.2027):** `nginx_guard_test.sh` 36 von 36 (mit den neuen Schritten dafür), `guard_device_test.sh` 14 von 14 bestanden.
- Offen: Reset (Nr. 5).

## Notausgang für Nutzer

Kommt in die Doku, in dieser Reihenfolge:

1. DSM über den DSM-Port öffnen, dort ist AutoBan nie im Weg.
2. NAS neu starten: Es startet ohne die Regeln. Ist die Funktion bestätigt, setzt AutoBan sie kurz danach wieder ein.
3. In DSM die automatische Blockierung ausschalten oder AutoBan stoppen.
4. Einfacher Reset am Gerät.

## Bekannte Grenzen

- Ein Zugriffskontrollprofil am Reverse Proxy ersetzt unsere Regeln für diesen Eintrag.
- Reine Umleitungen beantwortet nginx vor der Prüfung. Gesperrte Besucher sehen die Umleitung, aber keinen Inhalt.
- Wer DSM nur über den Reverse Proxy öffnet, kann dort gesperrt werden. Der DSM-Port bleibt offen.
