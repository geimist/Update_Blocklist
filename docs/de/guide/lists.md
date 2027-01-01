# Sperrlisten auswählen

AutoBan startet mit der Liste von [blocklist.de](https://www.blocklist.de/de/index.html). Für die meisten ist das eine gute Grundlage. Willst du mehr abdecken, ergänze weitere Listen.

## Bewährte Listen

| Liste | Inhalt | Größe | Aktualisierung |
|---|---|---|---|
| **blocklist.de** (Standard) | Angriffe auf SSH, Mail, Web und andere Dienste, gemeldet von teilnehmenden Servern | rund 25.000 | alle 30 Minuten |
| **GreenSnow** | Angriffe verschiedener Art, außer Spam | rund 2.300 | alle 30 Minuten |
| **AbuseIPDB, 1 Tag** | Adressen mit sehr hoher Missbrauchswertung, gemeldet am letzten Tag | rund 99.000 | täglich |
| **AbuseIPDB, 30 Tage** | Dasselbe für die letzten 30 Tage | rund 198.000 | täglich |

Größen vom 27. Dezember 2026. Sie ändern sich ständig.

Die letzten drei stellt das [FireHOL-Projekt](https://iplists.firehol.org/) bereit, das viele öffentliche Sperrlisten sammelt:

GreenSnow:

```text
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/greensnow.ipset
```

AbuseIPDB, 1 Tag:

```text
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/abuseipdb_1d.ipset
```

AbuseIPDB, 30 Tage:

```text
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/abuseipdb_30d.ipset
```

## Liste hinzufügen {#add-a-list}

1. Öffne in AutoBan **Einstellungen → Erweitert**.
2. Trage die URL unter **Weitere Quellen** ein, eine pro Zeile.
3. Klicke auf **Speichern** und dann in der **Übersicht** auf **Einmal ausführen**.

blocklist.de bleibt als Hauptliste aktiv. Doppelte Adressen werden nur einmal übernommen. Ist eine weitere Quelle nicht erreichbar, überspringt AutoBan sie und importiert die anderen.

::: warning Nur einzelne Adressen
AutoBan übernimmt einzelne IP-Adressen. Bereiche wie `192.0.2.0/24` überspringt es. Wähle bei FireHOL Listen mit der Endung `.ipset`. Listen mit der Endung `.netset` bestehen großenteils aus Bereichen und sind deshalb meist ungeeignet.
:::

Mehr Listen bedeuten nicht automatisch mehr Sicherheit. Jede Liste kann Adressen enthalten, die zu Unrecht gesperrt sind, und lange Listen brauchen mehr Zeit.

## Große Listen klein halten {#keep-it-small}

Eine Liste mit fast 200.000 Adressen wird viel kürzer, wenn du sie mit der Firewall deiner Synology kombinierst. Die Firewall hält ganze Länder fern. Die Blockliste muss dann nur noch die Länder abdecken, die du zulässt.

<FilterRoute />

### 1. Firewall einrichten

**Auf dem NAS (DSM):** Öffne **Systemsteuerung → Sicherheit → Firewall**, schalte die Firewall ein und klicke auf **Regeln bearbeiten**. Lege die Regeln in dieser Reihenfolge an:

1. **Lokales Netz zulassen:** Wähle unter **Quell-IP** die Option **Spezifische IP** und trage dein Heimnetz ein, zum Beispiel `192.168.1.0` mit der Subnetzmaske `255.255.255.0`. Ohne diese Regel sperrst du dich womöglich selbst aus.
2. **Länder zulassen:** Wähle unter **Quell-IP** die Option **Standort** und dort die Länder, die du brauchst. Oft reicht das eigene.
3. **Alles andere verweigern:** Lege am Ende eine Regel an, die alle Ports für alle Quelladressen verweigert.

DSM prüft die Regeln von oben nach unten, der erste Treffer zählt.

**Auf dem Router (SRM):** Öffne **Netzwerk-Center → Sicherheit → Firewall** und lege mit **Erstellen** zwei Regeln in dieser Reihenfolge an:

1. **Länder zulassen:** Wähle als Quelle unter **IP-Adresse** die Option **Region** und dort die Länder, die du brauchst.
2. **Alles andere aus dem Internet verweigern:** Wähle als Quelle unter **Netzwerkschnittstelle** die Option **Internet**. Dein Heimnetz ist davon nicht betroffen.

Beachte auch die weiteren [Empfehlungen für Router](/de/guide/settings#router).

### 2. Filter in AutoBan setzen

1. Stelle unter **Einstellungen → Erweitert** die Einstellung **GeoIP** auf `blockonly`.
2. Trage unter **Länder** dieselben Länder ein wie in der Firewall, zum Beispiel `DE` für Deutschland. Die Kürzel stehen in der [ISO-Länderliste](https://de.wikipedia.org/wiki/ISO-3166-1-Kodierliste) in der Spalte ALPHA-2.
3. Klicke auf **Speichern** und dann in der **Übersicht** auf **Einmal ausführen**.

AutoBan übernimmt jetzt nur noch gelistete Adressen aus diesen Ländern.

::: danger Nur zusammen mit der Firewall
Mit `blockonly` werden gelistete Adressen aus allen anderen Ländern nicht gesperrt. Die Firewall muss diese Länder deshalb fernhalten. Gibst du dort ein weiteres Land frei, trage es auch in AutoBan ein.
:::

### 3. Ergebnis prüfen

Öffne in AutoBan unter **System** das Protokoll. Nach dem Lauf sollte dort eine Zeile wie `GeoIP kept 1200, skipped 180000` stehen. Steht dort `GeoIP unavailable, filter off`, ließ sich der Filter nicht nutzen und AutoBan hat die ganze Liste importiert.

Früher importierte Adressen verschwinden, sobald sie ablaufen. Soll die Liste sofort klein sein, klicke unter **System** auf **Blockliste leeren** und dann in der **Übersicht** auf **Einmal ausführen**. Das löscht auch Sperren, die du oder DSM eingetragen haben.

### Gut zu wissen

- **Auf Reisen:** Gib dein Reiseland vor der Abfahrt in der Firewall frei oder verbinde dich per VPN mit deinem Heimnetz.
- **Let's Encrypt:** Zertifikate werden aus verschiedenen Ländern über Port 80 geprüft. Schlägt die Verlängerung fehl, gib Port 80 dafür vorübergehend für alle Länder frei.
- **Schutz für Webseiten:** Eine kurze Liste hält auch deinen Webserver schnell. Bei sehr langen Listen nutzt der [Schutz für Webseiten](/de/guide/web-protection#limit) auf langsamen Geräten nur einen Teil der Adressen.
- **Kein vollständiger Schutz:** Angreifer können auch Adressen aus deinem Land nutzen. Genau dort hilft die Blockliste.
