# Webseiten schützen

DSM wendet seine Blockliste nicht auf Web Station und den Reverse Proxy an. Gesperrte Adressen erreichen Webseiten und Container dort weiterhin. AutoBan kann diese Lücke auf Wunsch schließen: Gesperrte Adressen bekommen dann nur noch eine Fehlerseite (403).

Das gilt für alle Seiten der Web Station, egal ob nginx oder Apache sie ausliefert. Eine Freigabe in einer `.htaccess`-Datei hebt die Sperre nicht auf.

Der Schutz ist standardmäßig aus. Es gibt ihn für NAS mit DSM 6 und 7, nicht für Router mit SRM.

![Der Schutz ist aktiv](/img/protect-de.png)

## Einschalten {#turn-on}

1. Trage deine eigene feste Adresse, falls du eine hast, in DSM [als zugelassen ein](/de/guide/installation#allow-your-address).
2. Öffne in AutoBan den Reiter **Webseiten-Schutz** und klicke unter **Schutz für Web Station und Reverse Proxy** auf **Einschalten**. AutoBan testet die Regeln zuerst getrennt vom laufenden Webserver.
3. Prüfe, ob alles wie gewohnt funktioniert:
   - **Zu Hause:** Öffne deine Webseiten und Container über ihre Domain.
   - **Von außen:** Öffne sie auch am Handy, mit ausgeschaltetem WLAN. Nur so siehst du, ob sie aus dem Internet erreichbar sind, denn dein Heimnetz ist immer erlaubt.
   - **Über einen Dienst davor:** Nutzt du zum Beispiel Cloudflare, rufe auch diese Adressen auf.
4. Klicke innerhalb von 5 Minuten auf **Alles funktioniert**. Ohne Bestätigung schaltet AutoBan den Schutz wieder aus. Siehst du eine Fehlerseite, klicke auf **Ausschalten**.

![AutoBan wartet auf die Bestätigung und zeigt, was zu prüfen ist](/img/confirm-de.png)

Ob gesperrte Adressen wirklich abgewiesen werden, musst du nicht prüfen. Das testet AutoBan selbst.

Die Bestätigung ist nur beim Einschalten nötig, nicht nach einem Neustart oder bei neuen Listen.

## So verhält sich der Schutz {#behavior}

**Der direkte Zugang zu DSM bleibt frei.** Die Regeln gelten nicht für den DSM-Port. Dort prüft DSM die Blockliste wie bisher selbst. Rufst du DSM über einen eigenen Eintrag im Reverse Proxy auf, gilt die Blockliste auch auf diesem Weg.

**Lokale Netze und zugelassene Adressen sind immer erlaubt.** Private Netze, das eigene IPv6-Netz und die Zulassungsliste von DSM haben Vorrang vor jeder Sperre.

**Im Zweifel ohne Schutz.** AutoBan prüft jede Minute, ob DSM und die Webseiten richtig antworten. Stimmt etwas nicht, entfernt es die Regeln, statt dich auszusperren.

| Was passiert | Wann der Schutz reagiert |
|---|---|
| Du entsperrst eine Adresse in DSM oder lässt sie zu | nach etwa einer Minute |
| Neue Sperren kommen dazu | spätestens nach etwa 15 Minuten |
| Das NAS startet neu | Die Regeln kommen erst zurück, wenn DSM 5 Minuten lang erreichbar war. |
| Du schaltest die automatische Blockierung in DSM aus | Der Schutz pausiert nach etwa einer Minute und kommt beim Einschalten von selbst zurück. |
| DSM antwortet nicht | AutoBan entfernt die Regeln. Sie kommen von selbst zurück, sobald DSM wieder antwortet. |
| Der Selbsttest schlägt fehl | AutoBan schaltet den Schutz aus und meldet sich über DSM. |

Ist der Schutz ausgefallen oder eingeschränkt, steht das in AutoBan ganz oben. Dauert es länger als zwei Stunden, bekommst du außerdem eine Meldung von DSM.

## Große Listen {#limit}

Der Webserver geht bei jeder Anfrage alle Regeln durch. Wie viele er verträgt, hängt vom Gerät ab. AutoBan misst das und erlaubt höchstens 1 Millisekunde Mehraufwand pro Anfrage und höchstens 500.000 Regeln. Wie viel davon genutzt ist, zeigt der Balken im Reiter **Webseiten-Schutz**.

1. Zuerst fasst AutoBan benachbarte Adressen zu Netzen zusammen. Dabei geht keine Sperre verloren, und es wird keine zusätzliche Adresse gesperrt.
2. Reicht das nicht, nutzt es für den Webserver nur einen Teil der Adressen. Vorrang haben Adressen, die DSM selbst gesperrt hat, danach große Netze.
3. Nach etwa einer Stunde versucht AutoBan es wieder mit allen Adressen. Oft war das NAS nur gerade beschäftigt.

**Die Blockliste von DSM bleibt dabei immer vollständig.** Gekürzt werden nur die Regeln für den Webserver. Bleibt der Schutz dauerhaft eingeschränkt, [halte die Liste kleiner](/de/guide/lists#keep-it-small).

## Was ungeschützt bleibt {#gaps}

| Zugang | Warum | Was du tun kannst |
|---|---|---|
| Container über einen eigenen Port | Die Anfrage geht am Reverse Proxy vorbei. | Richte einen Eintrag im Reverse Proxy ein und leite den Port des Containers im Router nicht weiter. |
| Pakete anderer Anbieter mit eigenem Port | Viele fragen die Blockliste von DSM nicht ab. | Verbinde dich per VPN, oder nutze den Reverse Proxy, falls das Paket das unterstützt. |
| Einträge mit Zugriffskontrollprofil | Das Profil ersetzt die Regeln von AutoBan. | Lass im Profil nur Adressen zu, die du kennst, und verweigere am Ende alle anderen: `0.0.0.0/0` und für IPv6 `::/0`. Ohne diese letzten Regeln sperrt das Profil niemanden. |
| QuickConnect-Relay | Dein NAS sieht die echte Adresse nicht. | Schalte den DSM-Zugriff über QuickConnect ab, wenn du ihn nicht brauchst. |
| Proxy oder CDN auf einem anderen Gerät | Dein NAS sieht oft nur die Adresse des Proxys. | Sperre Angreifer am Proxy. |

::: warning Firewall und Docker
Docker legt eigene Firewallregeln an. Laut [Docker](https://docs.docker.com/engine/network/packet-filtering-firewalls/) können veröffentlichte Ports deshalb erreichbar bleiben, obwohl eine andere Firewallregel sie sperrt. Verlass dich bei Containern nicht allein auf die Firewall von DSM.
:::

## Du kommst nicht mehr auf deine Webseiten {#locked-out}

1. Öffne DSM über den DSM-Port, zum Beispiel `https://192.168.1.10:5001`. Von unterwegs hilft ein VPN.
2. Schalte den Schutz in AutoBan aus, oder entsperre deine Adresse in DSM.
3. Geht das nicht, starte das NAS neu. Danach gelten die Regeln mindestens 5 Minuten lang nicht. In dieser Zeit kannst du den Schutz ausschalten.

## Zugriffsversuche zählen {#attempts}

AutoBan kann zählen, wie oft gesperrte Adressen versuchen, sich mit deinem NAS zu verbinden. Das geht auch ohne den Schutz und zeigt dir, ob er sich für dich lohnt. Schalte die Zählung im Reiter **Webseiten-Schutz** unter **Zugriffsversuche gesperrter Adressen** ein. Das Diagramm findest du danach in der **Übersicht**, wenn du dort auf **Zugriffsversuche** umschaltest.

![Diagramm der Zugriffsversuche](/img/hits-de.png)

- **Webseiten, abgewiesen:** Der Schutz hat den Zugriff verhindert.
- **Webseiten, ohne Schutz:** Für die Adresse galt gerade keine Regel. Entweder war der Schutz aus, das NAS wurde erst vor wenigen Minuten neu gestartet, die Adresse ist neu auf der Liste (bis zu 15 Minuten), oder sie gehörte zum gekürzten Teil. Mit aktivem Schutz sollte dieser Wert klein bleiben.
- **Übrige Ports:** alles andere, auch wenn dort kein Dienst läuft. Die Dienste von DSM, etwa Anmeldung, SSH oder SMB, weisen gesperrte Adressen selbst ab. Nicht geschützt sind Container und die meisten Pakete anderer Anbieter, wenn sie einen eigenen Port öffnen. Der Zähler trennt das nicht. [Wo die Blockliste wirkt](/de/security#coverage) Öffnest du DSM über eine eigene Domain auf Port 80 oder 443, zählt das zu den Webseiten, weil sich beide den Port teilen.

Gezählt wird jede neue Verbindung, nicht jede Seite. AutoBan speichert nur Summen pro Stunde und keine IP-Adressen. Zugriffe über das QuickConnect-Relay oder einen vorgeschalteten Proxy fehlen.

**Auf Routern mit SRM** findest du die Zählung im Reiter **Zugriffsversuche**. Dort gibt es nur eine Summe für alle Ports. Sie enthält jeden Versuch, der beim Router ankommt, auch auf weitergeleiteten Ports und auf Ports ohne Dienst. Nach dem Ein- oder Ausschalten dauert es bis zu einer halben Minute, bis der Router reagiert.

## Für Neugierige {#technical-details}

::: details Technische Einzelheiten
- AutoBan legt in `/usr/local/etc/nginx/conf.d` die Dateien `http.autoban.conf` und `dsm.autoban.conf` ab. Die zweite nimmt die DSM-Oberfläche aus.
- Die Regeln selbst liegen in `/run/autoban/list.conf`, also im Arbeitsspeicher. Deshalb startet der Webserver nach einem Neustart immer ohne sie, auch wenn AutoBan nicht mehr startet.
- Jede neue Liste läuft zuerst in einem eigenen, kurzlebigen nginx. Dort prüft AutoBan die Syntax, die Wirkung und den Mehraufwand.
- Quelle ist allein die Blockliste von DSM. AutoBan liest sie dafür nur.
- Beim Stoppen oder Deinstallieren des Pakets entfernt AutoBan alle Regeln.
- Abgewiesene Zugriffe stehen in `/var/log/nginx/error.log`. Einträge mit der Adresse `192.0.2.1` stammen vom Selbsttest von AutoBan. Er läuft nach Änderungen und sonst einmal pro Stunde.
:::
