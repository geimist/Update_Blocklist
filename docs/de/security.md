# Was AutoBan schützt

AutoBan sperrt IP-Adressen, die anderswo schon durch Angriffe aufgefallen sind. Diese Seite erklärt, was das bringt und wo es endet.

## Was es dir bringt

**Weniger Versuche, Passwörter zu erraten.** Gelistete Adressen werden gesperrt, bevor sie zur Anmeldung kommen. Das hilft auch gegen Botnetze, die pro Adresse nur wenige Versuche machen und so unter der Grenze von DSM bleiben.

**Weniger Angriffsfläche für bekannte Angreifer.** Wer das Internet nach verwundbaren Geräten absucht, landet oft schnell auf Sperrlisten. Ist seine Adresse gesperrt, kann er eine neu entdeckte Lücke von dort aus nicht mehr an den geschützten Diensten ausprobieren.

**Ruhigere Protokolle.** Mit weniger automatischen Versuchen fallen ungewöhnliche Ereignisse eher auf.

DSM wendet die Blockliste auf Dienste an, die die automatische Blockierung unterstützen. Dazu gehören die DSM-Anmeldung, SSH, FTP, SMB, WebDAV, rsync, VPN und die mobilen Apps von Synology. Webseiten der Web Station und Ziele hinter dem Reverse Proxy von DSM [schützt sie nicht](#web-station). Bei anderen Anwendungen, etwa in Containern, prüfe gesondert, ob sie erfasst sind.

## Was es nicht leistet

- **Es schließt keine Sicherheitslücken.** Das können nur Updates.
- **Es erkennt keine neuen Angreifer.** Eine Adresse muss erst irgendwo auffallen, bevor sie auf einer Liste steht.
- **Es kann sich irren.** Eine Adresse kann auf einer Liste stehen, obwohl ihr heutiger Nutzer nichts getan hat. Vertrauenswürdige Adressen kannst du in DSM zulassen.
- **Es wirkt nicht über das QuickConnect-Relay.** Auf diesem Weg sieht dein Gerät die echte Adresse des Besuchers nicht. Das gilt auch für die Firewall von DSM. Brauchst du DSM nicht über QuickConnect, schalte den DSM-Zugriff in den erweiterten Einstellungen von QuickConnect ab. Mobile Apps, Drive und Dateifreigabe bleiben nutzbar.
- <span id="web-station"></span>**Es schützt weder Web Station noch den Reverse Proxy von DSM.** Gesperrte Adressen können Webseiten und Anwendungen, die du darüber bereitstellst, weiterhin aufrufen. Das ist keine Einschränkung von AutoBan, sondern von DSM: AutoBan trägt die Adressen in die Blockliste ein, aber DSM wendet sie auf diese Zugriffe nicht an. Das gilt genauso für Adressen, die du von Hand einträgst oder die DSM selbst sperrt. Schütze solche Anwendungen mit einer eigenen Anmeldung und über die Firewall. Für den Reverse Proxy kannst du außerdem Zugriffskontrollprofile nutzen.
- **Hinter einem vorgeschalteten Reverse Proxy** auf einem anderen Gerät sieht DSM womöglich nur die Adresse des Proxys. Sperre Angreifer dann am Proxy.

## Was du außerdem tun solltest

1. **Installiere Updates zeitnah,** für DSM und für Pakete.
2. **Schalte die Zwei-Faktor-Authentifizierung ein,** mindestens für alle Administratorkonten.
3. **Nutze starke, einmalige Passwörter** und deaktiviere das Standardkonto `admin`.
4. **Gib so wenig wie möglich frei.** Ein Dienst, der aus dem Internet nicht erreichbar ist, kann von dort nicht angegriffen werden. Für den Fernzugriff ist ein VPN meist die bessere Wahl.
5. **Leite keine Standardports nach außen,** sofern die Anwendung das zulässt. Ports wie 22 für SSH oder 5000 und 5001 für DSM werden ständig automatisch abgesucht. Ein anderer externer Port hält viele dieser Versuche ab, ersetzt aber keine der übrigen Maßnahmen.
6. **Nutze Subdomains oder Aliasse statt einzelner Portfreigaben.** Du richtest sie unter **Systemsteuerung → Anmeldeportal** ein (bei DSM 6 **Anwendungsportal**). So sind mehrere Anwendungen über einen einzigen HTTPS-Port erreichbar, und du musst nicht für jede einen eigenen öffnen. Beachte aber, dass DSM die Blockliste auf Ziele hinter dem Reverse Proxy [nicht anwendet](#web-station). Verwende dafür möglichst ein Wildcard-Zertifikat, denn die Namen in einzelnen Zertifikaten sind öffentlich einsehbar.
7. **Richte die Firewall ein** und [lass nur die Länder zu, die du brauchst](/de/guide/lists#keep-it-small).
8. **Lass die automatische Blockierung in DSM eingeschaltet.**
9. **Sichere deine Daten,** mit mindestens einer Kopie, an die ein Angreifer nicht herankommt.

## Statistik, die der Entwicklung hilft {#statistics}

Einmal im Monat meldet AutoBan, auf welchem Modell und mit welcher DSM- und AutoBan-Version es läuft. So fließt die Arbeit in die Geräte und Versionen, die wirklich im Einsatz sind. Gesperrte Adressen, Protokolle, Zugangsdaten und Dateien bleiben auf deinem Gerät. Eine zufällige Kennung sorgt dafür, dass jede Installation nur einmal zählt.

::: details Gesendet werden
- Gerätemodell
- DSM-Version und -Build
- AutoBan-Version
- Prozessorarchitektur
- zufällige Kennung der Installation
- deine Antwort auf die Frage, ob AutoBan funktioniert, falls du sie beantwortet hast
:::
