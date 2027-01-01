<script setup lang="ts">
import { computed } from 'vue'
import { useData, withBase } from 'vitepress'
import DownloadLinks from './DownloadLinks.vue'
import RoadBarrier from './RoadBarrier.vue'

// Set to false to show the road as a still image.
const animated = true

const { lang } = useData()
const de = computed(() => lang.value.startsWith('de'))
const link = (p: string) => withBase((de.value ? '/de' : '') + p)

const BSI = 'https://www.bsi.bund.de/DE/Service-Navi/Presse/Pressemitteilungen/Presse2026/261119_Lagebericht.html'
const DBIR = 'https://www.verizon.com/business/resources/executivebriefs/2026-dbir-executive-summary.pdf'
const SYNOLOGY = computed(() => `https://www.synology.com/${de.value ? 'de-de' : 'en-global'}/company/news/article/BruteForce`)

const t = computed(() => de.value ? {
  title: 'Bekannte Angreifer bleiben draußen.',
  lead: 'AutoBan versorgt deine Synology automatisch mit aktuellen Sperrlisten. Adressen, die anderswo durch Angriffe aufgefallen sind, weist sie ab, bevor sie bei dir das erste Passwort probieren.',
  start: 'Installation ansehen',
  nowT: 'Angriffe laufen heute automatisch',
  now: [
    'Botnetze suchen rund um die Uhr nach erreichbaren Geräten. Ob dahinter ein Unternehmen steht oder ein NAS mit Familienfotos, spielt für sie keine Rolle.',
    'Gleichzeitig werden immer mehr Sicherheitslücken bekannt, und sie werden immer schneller ausgenutzt.'],
  synA: 'Auch Synology-Geräte sind ein Ziel: 2021 ', synL: 'warnte Synology', synB: ' vor einem Botnetz, das massenhaft Passwörter an NAS durchprobierte, und empfahl unter anderem, die automatische Blockierung einzuschalten.',
  sign: [
    ['Neue Sicherheitslücken pro Tag', '160'],
    ['Tage bis zur ersten Ausnutzung einer Lücke', '8'],
    ['Datenpannen, die mit einer Lücke begannen', '31 %']],
  srcA: '160 pro Tag, 35 % mehr als im Vorjahr, und 8 Tage im 2. Quartal 2026 (Durchschnitt im Vorjahreszeitraum: 53): ', srcB: 'BSI, Lagebericht 2026', srcC: '. 31 %: ', srcD: 'Verizon, DBIR 2026', srcE: ' (englisch).',
  whyT: 'Sperren, bevor es losgeht',
  why: 'Deine Synology kann Adressen selbst blockieren, aber erst nach mehreren Fehlversuchen an deinem eigenen Gerät. Große Botnetze umgehen das, indem jede Adresse nur wenige Versuche macht. AutoBan nutzt die Erfahrung anderer: Wer dort schon angegriffen hat, steht bei dir bereits auf der Liste.',
  gains: [
    ['Immer aktuell', 'AutoBan holt die Liste standardmäßig alle 30 Minuten. Neue Angreifer kommen dazu, alte Einträge laufen nach 7 Tagen ab.'],
    ['Keine Lücke beim Aktualisieren', 'Bestehende Sperren bleiben aktiv, während die neuen eingetragen werden. Ist eine Liste einmal nicht erreichbar, bleibt der bisherige Schutz bestehen.'],
    ['Deine Freigaben gelten weiter', 'Adressen, die du in DSM selbst erlaubt oder dauerhaft gesperrt hast, lässt AutoBan unverändert.']],
  stepsT: 'So läuft es ab',
  steps: [
    ['Laden', 'AutoBan lädt die Liste von blocklist.de. Dort melden Server aus aller Welt Angriffe, die sie gerade erlebt haben.'],
    ['Abgleichen', 'Neue Adressen kommen hinzu, abgelaufene fallen weg. Vorher legt AutoBan eine Sicherung an.'],
    ['Abweisen', 'Deine Synology blockiert die Adressen mit ihrer eigenen Blockliste.']],
  featT: 'Einmal einrichten, dann läuft es',
  feats: [
    ['Eigene Oberfläche', 'Stand, Einstellungen und Protokoll in einem Fenster, in 20 Sprachen. Bei Problemen meldet sich AutoBan über DSM.', '/guide/settings'],
    ['Weitere Sperrlisten', 'Ergänze blocklist.de um andere Quellen, zum Beispiel AbuseIPDB.', '/guide/lists'],
    ['Filter nach Ländern', 'Übernimm nur Adressen aus Ländern, die für dich eine Rolle spielen.', '/guide/lists#keep-it-small'],
    ['Verlauf im Blick', 'Ein Diagramm zeigt, wie sich deine Blockliste Tag für Tag entwickelt. Einzelne Läufe stehen in einer Tabelle.', '/guide/settings#runs'],
    ['Schutz für Webseiten', 'Auf dem NAS wendet AutoBan die Blockliste auf Wunsch auch auf Web Station und Reverse Proxy an. DSM allein macht das nicht.', '/guide/web-protection'],
    ['Zurück per Klick', 'Gestaffelte Sicherungen der Blockliste, vom Ausgangszustand bis zur letzten Stunde.', '/guide/settings#backups']],
  shot: 'Die Übersicht von AutoBan, hier mit eingeschaltetem Webseiten-Schutz.', img: 'overview-de.png',
  limT: 'Eine Schutzschicht, nicht die einzige',
  lim: 'AutoBan verringert die Zahl der Angreifer, die dein Gerät überhaupt erreichen. Unbekannte Angreifer erkennt es nicht, und Sicherheitslücken schließt nur ein Update. Halte DSM aktuell, nutze starke Passwörter mit zweitem Faktor und gib nur frei, was du wirklich brauchst.',
  limL: 'Was AutoBan schützt und was nicht',
  dlT: 'Herunterladen', dl: 'AutoBan ist kostenlos und läuft auf NAS mit DSM 6 und 7 sowie auf Routern mit SRM.',
  more: 'Paketquelle für Updates einrichten',
} : {
  title: 'Known attackers stay outside.',
  lead: 'AutoBan automatically keeps your Synology supplied with current block lists. Addresses caught attacking elsewhere are turned away before they try their first password on you.',
  start: 'Read the installation guide',
  nowT: 'Attacks run on autopilot',
  now: [
    'Botnets search for reachable devices around the clock. Whether they find a company or a NAS full of family photos makes no difference to them.',
    'At the same time, more and more vulnerabilities are being found, and they are exploited faster and faster.'],
  synA: 'Synology devices are a target too: in 2021, ', synL: 'Synology warned', synB: ' of a botnet trying passwords on NAS devices on a large scale. One of its recommendations was to turn on auto block.',
  sign: [
    ['New vulnerabilities per day', '160'],
    ['Days until a vulnerability is first exploited', '8'],
    ['Breaches that began with a vulnerability', '31%']],
  srcA: '160 per day, 35% more than the year before, and 8 days in Q2 2026 (average in the previous reporting period: 53): ', srcB: 'BSI, the German cyber security agency, 2026 report', srcC: ' (German). 31%: ', srcD: 'Verizon, 2026 DBIR', srcE: '.',
  whyT: 'Blocked before it starts',
  why: 'Your Synology can block addresses by itself, but only after several failed attempts on your own device. Large botnets get around that by making just a few attempts from each address. AutoBan draws on the experience of others: whoever attacked them is already on your list.',
  gains: [
    ['Always current', 'By default, AutoBan fetches the list every 30 minutes. New attackers are added, and old entries expire after 7 days.'],
    ['No gap during updates', 'Existing blocks stay active while new ones are added. If a list cannot be reached for a while, the protection you already have remains.'],
    ['Your own rules still count', 'AutoBan leaves addresses alone that you have allowed or permanently blocked in DSM yourself.']],
  stepsT: 'How it works',
  steps: [
    ['Fetch', 'AutoBan downloads the list from blocklist.de, where servers around the world report attacks they have just seen.'],
    ['Compare', 'New addresses are added and expired ones removed. AutoBan makes a backup first.'],
    ['Turn away', 'Your Synology blocks the addresses using its own block list.']],
  featT: 'Set it up once and let it run',
  feats: [
    ['Its own interface', 'Status, settings and log in one window, in 20 languages. If something goes wrong, AutoBan notifies you through DSM.', '/guide/settings'],
    ['More block lists', 'Add other sources to blocklist.de, such as AbuseIPDB.', '/guide/lists'],
    ['Filter by country', 'Import only addresses from countries that matter to you.', '/guide/lists#keep-it-small'],
    ['See what happened', 'A chart shows how your block list develops day by day. A table lists the individual runs.', '/guide/settings#runs'],
    ['Protection for websites', 'On a NAS, AutoBan can also apply the block list to Web Station and the reverse proxy. DSM alone does not.', '/guide/web-protection'],
    ['Go back with a click', 'Staggered backups of the block list, from the original state to the last hour.', '/guide/settings#backups']],
  shot: 'The AutoBan overview, here with website protection turned on.', img: 'overview-en.png',
  limT: 'One layer of protection, not the only one',
  lim: 'AutoBan reduces the number of attackers that get to your device at all. It does not recognize unknown attackers, and only an update fixes a vulnerability. Keep DSM up to date, use strong passwords with a second factor, and expose only what you really need.',
  limL: 'What AutoBan protects and what it does not',
  dlT: 'Download', dl: 'AutoBan is free and runs on NAS devices with DSM 6 and 7 and on routers with SRM.',
  more: 'Set up the package source for updates',
})
</script>

<template>
  <div class="home">
    <section class="hero">
      <div class="hero-in">
        <div>
          <h1>{{ t.title }}</h1>
          <p class="lead">{{ t.lead }}</p>
          <DownloadLinks compact>
            <a class="btn ghost" :href="link('/guide/installation')">{{ t.start }}</a>
          </DownloadLinks>
        </div>
        <RoadBarrier :animated="animated" />
      </div>
    </section>

    <section class="situation">
      <div>
        <h2>{{ t.nowT }}</h2>
        <p v-for="p in t.now" :key="p">{{ p }}</p>
        <p>{{ t.synA }}<a :href="SYNOLOGY">{{ t.synL }}</a>{{ t.synB }}</p>
      </div>
      <div>
        <dl class="sign">
          <div v-for="[k, v] in t.sign" :key="k"><dt>{{ k }}</dt><dd>{{ v }}</dd></div>
        </dl>
        <p class="source">{{ t.srcA }}<a :href="BSI">{{ t.srcB }}</a>{{ t.srcC }}<a :href="DBIR">{{ t.srcD }}</a>{{ t.srcE }}</p>
      </div>
    </section>

    <section class="split">
      <h2>{{ t.whyT }}</h2>
      <div>
        <p>{{ t.why }}</p>
        <div v-for="[h, p] in t.gains" :key="h" class="gain"><h3>{{ h }}</h3><p>{{ p }}</p></div>
      </div>
    </section>

    <section class="split">
      <h2>{{ t.stepsT }}</h2>
      <ol class="steps">
        <li v-for="[h, p] in t.steps" :key="h"><h3>{{ h }}</h3><p>{{ p }}</p></li>
      </ol>
    </section>

    <section>
      <h2>{{ t.featT }}</h2>
      <div class="feats">
        <div v-for="[h, p, l] in t.feats" :key="h"><h3><a :href="link(l)">{{ h }}</a></h3><p>{{ p }}</p></div>
      </div>
      <figure class="shot">
        <img :src="withBase('/img/' + t.img)" :alt="t.shot" width="1650" height="1074" loading="lazy" />
        <figcaption>{{ t.shot }}</figcaption>
      </figure>
    </section>

    <section class="split">
      <h2>{{ t.limT }}</h2>
      <div><p>{{ t.lim }}</p><p><a :href="link('/security')">{{ t.limL }}</a></p></div>
    </section>

    <section class="split">
      <h2>{{ t.dlT }}</h2>
      <div><p>{{ t.dl }}</p><DownloadLinks /><p><a :href="link('/download')">{{ t.more }}</a></p></div>
    </section>
  </div>
</template>
