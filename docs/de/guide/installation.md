# Installation und Update

## Voraussetzungen

- ein Synology NAS mit DSM 6 oder DSM 7 oder ein Synology Router mit SRM ab 1.2
- ein Administratorkonto
- beim Router: ein USB-Laufwerk, das angeschlossen bleibt ([warum?](/de/guide/settings#router))

## Installieren

1. Lade die Datei für dein System [herunter](/de/download).
2. Öffne das Paket-Zentrum und klicke auf **Manuelle Installation**.
3. Wähle die SPK-Datei aus und folge dem Assistenten. DSM weist darauf hin, dass das Paket nicht von Synology stammt. Bestätige den Hinweis.
4. Öffne AutoBan über das Hauptmenü.

Lehnen DSM 6 oder SRM das Paket wegen des Herausgebers ab, erlaube im Paket-Zentrum unter **Einstellungen → Allgemein** Pakete von **jedem Herausgeber**.

## Der erste Lauf

Der Zeitplan ist nach der Installation schon aktiv. Willst du nicht warten, klicke in der **Übersicht** auf **Einmal ausführen**. Der erste Lauf dauert länger als die späteren, weil die ganze Liste neu ist.

Das Ergebnis zeigt die **Übersicht**, Einzelheiten stehen unter **System → Läufe**. Auch in DSM siehst du die importierten Adressen: **Systemsteuerung → Sicherheit → Schutz**, dort in der Zulassungs- und Blockierliste (bei DSM 6 unter **Sicherheit → Konto**).

::: tip Automatische Blockierung eingeschaltet lassen
Lass an derselben Stelle in DSM **Automatische Blockierung aktivieren** eingeschaltet. AutoBan deckt bekannte Angreifer ab, die Sperre von DSM alle, die noch auf keiner Liste stehen.
:::

## Eigene Adresse freigeben {#allow-your-address}

Bevor du dich auf Sperrlisten verlässt, trage dein Heimnetz in DSM als zugelassen ein. Zugelassene Adressen ändert AutoBan nicht.

## Umstieg vom Skript

Hast du bisher `update_blocklist.sh` im Aufgabenplaner genutzt, deaktiviere oder lösche diese Aufgabe nach der Installation des Pakets. AutoBan zeigt einen Hinweis, wenn es eine aktive Aufgabe findet.

## Update

Installiere die neue SPK-Datei über die vorhandene Version oder aktualisiere im Paket-Zentrum über die [Paketquelle](/de/download#package-source). Einstellungen und Verlauf bleiben erhalten.

## Von DSM 6 auf DSM 7 {#dsm-7}

Nach dem DSM-Upgrade bleibt das Paket für DSM 6 gestoppt. Lade die Datei für DSM 7 [herunter](/de/download) und installiere sie über das alte Paket. Deinstalliere das alte nicht vorher, denn dabei werden Einstellungen, Verlauf und Sicherungen gelöscht.

## Deinstallieren

Entferne AutoBan im Paket-Zentrum. Auf einem NAS werden dabei auch Einstellungen, Verlauf und Sicherungen gelöscht. Auf einem Router wählst du, ob sie erhalten bleiben.

Bereits importierte Adressen bleiben in der Blockliste von DSM, bis sie ablaufen. Sollen sie sofort weg, klicke vor dem Deinstallieren in AutoBan unter **System** auf **Blockliste leeren**. Das löscht alle gesperrten Adressen, auch die von dir oder DSM eingetragenen.
