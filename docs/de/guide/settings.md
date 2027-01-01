# Einstellungen

Die Standardeinstellungen passen für die meisten NAS. Diese Seite zeigt, wo du was findest und was du anpassen kannst.

## Aufbau {#overview}

![Die Übersicht von AutoBan](/img/overview-de.png)

| Reiter | Inhalt |
|---|---|
| **Übersicht** | Der aktuelle Stand auf einen Blick und der Verlauf als Diagramm. Hier startest du einen einzelnen Lauf und schaltest den Zeitplan ein oder aus. |
| **Einstellungen** | Listen, Intervall, Filter und Benachrichtigungen. |
| **Webseiten-Schutz** | Schutz für Web Station und Reverse Proxy und die Zählung der Zugriffsversuche. Auf Routern mit SRM heißt dieser Reiter **Zugriffsversuche** und enthält nur die Zählung. |
| **System** | Läufe, Sicherungen, Hilfe und Protokoll. |

## Grundeinstellungen

Du findest sie im Reiter **Einstellungen**. Das **i** neben jeder Einstellung zeigt eine Kurzerklärung. Änderungen gelten erst, wenn du auf **Speichern** klickst.

![Einstellungen von AutoBan mit geöffnetem Bereich Erweitert](/img/advanced-de.png)

| Einstellung | Standard | Bedeutung |
|---|---|---|
| **Zeitplan aktiv** | an | Importiert die Listen automatisch. Ist er aus, läuft AutoBan nur über **Einmal ausführen**. Ein- und ausschalten kannst du ihn auch in der **Übersicht**. |
| **Intervall** | 30 Minuten | Abstand zwischen zwei Importen, von 5 Minuten bis 24 Stunden. blocklist.de aktualisiert die Liste alle 30 Minuten, kürzere Abstände bringen daher selten etwas. |
| **IP nach Tagen entfernen** | 7 | Nach dieser Zeit laufen importierte Adressen ab. Steht eine Adresse dann noch auf der Liste, wird sie erneuert. `0` sperrt dauerhaft. |
| **blocklist.de Typ** | all | Die ganze Liste oder nur bestimmte Arten von Angriffen, etwa `ssh` und `mail`. Du kannst mehrere Typen auswählen. `all` enthält die anderen Listen bereits, nur `strongips` bringt weitere Adressen dazu. |
| **Listen-URL** | blocklist.de | Adresse der Hauptliste. AutoBan trägt sie passend zum Typ ein. Eine eigene Adresse ersetzt die ausgewählten Typen. |
| **IPv6 importieren** | aus | Übernimmt auch IPv6-Adressen. Schalte es ein, wenn dein Gerät aus dem Internet über IPv6 erreichbar ist. |

::: warning Dauerhaft sperren
IP-Adressen wechseln den Besitzer. Eine Adresse, von der heute ein Angriff kommt, kann nächste Woche jemand anderem gehören. Deshalb empfehlen wir eine Ablaufzeit.

Mit `0` importierte Adressen laufen nie ab, auch nicht, wenn du den Wert später änderst. AutoBan kann sie nicht von Sperren unterscheiden, die du oder DSM eingetragen haben, und lässt sie deshalb stehen. Willst du sie loswerden, stelle zuerst den Wert um und speichere. Klicke dann unter **System** auf **Blockliste leeren** und in der **Übersicht** auf **Einmal ausführen**. Das löscht auch Sperren, die du oder DSM eingetragen haben.
:::

## Erweitert

| Einstellung | Standard | Bedeutung |
|---|---|---|
| **Weitere Quellen** | keine | Zusätzliche Listen, eine URL pro Zeile. Siehe [Sperrlisten auswählen](/de/guide/lists). |
| **GeoIP** und **Länder** | off | Übernimmt nur Adressen aus bestimmten Ländern oder lässt bestimmte Länder aus. [Länderkürzel finden](#geoip) |
| **Download-Versuche** | 5 | Wie oft die Hauptliste angefragt wird, bevor ein Lauf als gescheitert gilt. |
| **Fehlversuche bis zur Meldung** | 3 | Nach so vielen Fehlern in Folge erhältst du eine DSM-Benachrichtigung. |
| **Erfolge bis zur Entwarnung** | 6 | Nach so vielen erfolgreichen Läufen folgt die Entwarnung. |
| **Benachrichtigungssprache** | Auto | Nutzt die Benachrichtigungssprache deines Systems. |
| **Liste** | Sperrliste | Lass hier **Sperrliste** stehen. **Freigabeliste** würde alle importierten Adressen als erlaubt eintragen. |
| **Anonyme Nutzungsstatistik senden** | an bei Neuinstallation | Zeigt, auf welchen Geräten und Versionen AutoBan genutzt wird. [Mehr dazu](/de/security#statistics) |

### GeoIP {#geoip}

- `off` übernimmt alle Adressen.
- `blockonly` behält nur Adressen aus den eingetragenen Ländern.
- `blockother` lässt Adressen aus den eingetragenen Ländern weg und behält alle anderen.

Länder trägst du als zweistellige Kürzel mit Komma ein, zum Beispiel `DE,AT,CH`. Alle Kürzel findest du in der [ISO-Länderliste](https://de.wikipedia.org/wiki/ISO-3166-1-Kodierliste) in der Spalte ALPHA-2. Achtung: Manche weichen vom Gewohnten ab, Großbritannien etwa ist `GB`, nicht `UK`. `blockonly` ist zusammen mit der Firewall sinnvoll. Wie das geht, steht unter [Große Listen klein halten](/de/guide/lists#keep-it-small).

## Läufe {#runs}

Das Diagramm in der **Übersicht** zeigt für jeden Tag die Gesamtzahl der gesperrten Adressen, die Größe der Liste und die neu hinzugefügten. Die einzelnen Läufe von heute und gestern stehen im Reiter **System**. Ältere fasst AutoBan zu Tageswerten zusammen.

![Der Reiter System mit Läufen, Sicherungen, Hilfe und Protokoll](/img/system-de.png)

## Webseiten schützen {#web-protection}

Nur auf NAS mit DSM 6 und 7: Im Reiter **Webseiten-Schutz** wendest du die Blockliste auch auf deine Webseiten und Container hinter dem Reverse Proxy an. **Zugriffsversuche gesperrter Adressen** zählt auf Wunsch mit, wie oft gesperrte Adressen es bei dir versuchen. Beides ist standardmäßig aus. [So funktioniert es](/de/guide/web-protection)

## Sicherungen {#backups}

Vor jedem Import sichert AutoBan die Blockliste. Es gibt Sicherungen von verschiedenen Zeitpunkten, vom Ausgangszustand vor dem ersten Import bis zur letzten Stunde. Wähle im Reiter **System** eine aus und klicke auf **Wiederherstellen**. Die aktuelle Blockliste wird dabei ersetzt.

**Blockliste leeren** löscht alle gesperrten Adressen, auch die von dir oder DSM eingetragenen. Zugelassene Adressen bleiben erhalten.

## AutoBan auf dem Router (SRM) {#router}

Der interne Speicher eines Routers soll nicht öfter beschrieben werden als nötig. Unter SRM empfehlen wir deshalb:

- **Intervall:** Bleib beim Standard von 30 Minuten oder wähle ein längeres Intervall.
- **USB-Laufwerk:** Schließe vor der Installation ein USB-Laufwerk an und lass es angeschlossen. Seit Version 1.2.4 speichert AutoBan dort Datenbank, Sicherungen und Protokolle. Fehlt das Laufwerk, nutzt AutoBan den internen Speicher und wechselt beim nächsten Start mit Laufwerk.
- **Firewall und GeoIP:** Blockiere in der Firewall alle Zugriffe aus dem Internet und gib nur die Länder frei, die du wirklich brauchst. Stelle dann in AutoBan **GeoIP** auf `blockonly` und trage dieselben Länder als [Kürzel](#geoip) ein. Um alle anderen kümmert sich die Firewall, die Blockliste bleibt klein und es wird weniger geschrieben. Ohne diese Firewall-Regeln lass GeoIP auf `off`, dem Standard.
- **Sperrlisten:** Mit dieser Kombination und einem USB-Laufwerk kannst du auch größere Listen wie AbuseIPDB gut nutzen. In die Blockliste kommen nur die Adressen aus deinen freigegebenen Ländern.

Die Schritte für NAS und Router stehen unter [Große Listen klein halten](/de/guide/lists#keep-it-small).
