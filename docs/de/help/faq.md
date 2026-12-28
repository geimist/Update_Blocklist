# Fragen und Fehlersuche

## Allgemein

### DSM hat schon eine automatische Blockierung. Wozu AutoBan?

DSM sperrt eine Adresse erst nach mehreren Fehlversuchen an deinem Gerät. AutoBan ergänzt Adressen, die bereits andere angegriffen haben. Beides ergänzt sich, lass also beides eingeschaltet.

### Brauche ich AutoBan, wenn mein NAS aus dem Internet nicht erreichbar ist?

Kaum. Hast du keine Ports freigegeben und verbindest dich nur per VPN, kommen Angreifer von außen gar nicht erst an dein Gerät.

### Bremst AutoBan mein NAS?

Ein Lauf dauert mit der Standardliste meist wenige Sekunden. Der erste Lauf und sehr große Listen brauchen länger. Die Dauer jedes Laufs siehst du unter **Läufe**.

### Was kostet AutoBan?

Nichts.

### Läuft es auch auf einem Router?

Ja, auf Synology Routern mit SRM ab 1.2. Lies dazu bitte die [Empfehlungen für SRM](/de/guide/settings#router).

## Zu Unrecht gesperrt

### Ich habe mich ausgesperrt

Verbinde dich über eine andere Adresse, zum Beispiel über das Mobilfunknetz oder aus deinem Heimnetz. Öffne dann in DSM **Systemsteuerung → Sicherheit → Schutz**, entferne deine Adresse aus der Blockierliste und trage sie als zugelassen ein.

### Jemand anderes kommt nicht mehr durch

Suche die Adresse in der Blockierliste von DSM und trage sie als zugelassen ein. Zugelassene Adressen ändert AutoBan nicht. Betroffene können sich auch beim Betreiber der Liste austragen lassen, zum Beispiel bei [blocklist.de](https://www.blocklist.de/de/delist.html).

### Wie mache ich alles rückgängig?

Stelle in AutoBan unter **Sicherungen der Systemdatenbank** den **Ausgangszustand** wieder her. Er stammt von vor dem ersten Import. Schalte vorher den Zeitplan aus, sonst importiert der nächste Lauf die Liste erneut.

## Probleme

### Es werden keine Adressen importiert

1. Prüfe, ob oben rechts in AutoBan **Zeitplan läuft** steht.
2. Klicke auf **Jetzt ausführen** und öffne danach das Protokoll.
3. `source not loaded` bedeutet, dass die Liste nicht geladen werden konnte. Öffne die Listen-URL im Browser und prüfe die Internetverbindung des NAS.
4. Nutzt du GeoIP, stelle es zum Test auf `off`.

### Eine weitere Liste wird nicht übernommen

Prüfe im Protokoll, ob die Quelle geladen wurde. Falls ja, sieh dir die Liste selbst an: AutoBan übernimmt nur einzelne Adressen und [überspringt Bereiche](/de/guide/lists#add-a-list).

### Der GeoIP-Filter wirkt nicht

Steht im Protokoll `GeoIP unavailable, filter off`, fehlen die Länderdaten des Systems oder Python. AutoBan importiert dann die ganze Liste. Auch Adressen, die vor dem Einschalten des Filters importiert wurden, bleiben bis zu ihrem Ablauf stehen.

### DSM meldet ein ungültiges Dateiformat

Vermutlich hast du die Datei für ein anderes System geladen. DSM 6, DSM 7 und SRM brauchen jeweils [eine eigene Datei](/de/download).

### Du kommst nicht weiter?

Klicke in AutoBan unter **Hilfe** auf **Supportdaten herunterladen**. Beschreibe das Problem dann in einem [Issue auf GitHub](https://github.com/geimist/AutoBan/issues). Die ZIP-Datei enthält deine Blockliste und Protokolle. Sieh sie durch, bevor du etwas daraus öffentlich machst.
