import { defineConfig, type DefaultTheme } from 'vitepress'
import { base, repo, siteUrl } from './site'

type Labels = Record<
  | 'guide' | 'start' | 'download' | 'installation' | 'usage' | 'settings' | 'lists' | 'websites' | 'router'
  | 'security' | 'limits' | 'help' | 'faq' | 'changelog' | 'issues', string>

const en: Labels = {
  guide: 'Guide', start: 'Getting started', download: 'Download', installation: 'Installation and updates',
  usage: 'Using AutoBan', settings: 'Settings', lists: 'Choosing block lists', websites: 'Protecting websites', router: 'AutoBan on a router (SRM)',
  security: 'Security', limits: 'What AutoBan protects', help: 'Help', faq: 'FAQ and troubleshooting',
  changelog: 'Changelog', issues: 'Report a problem'
}
const de: Labels = {
  guide: 'Anleitung', start: 'Einstieg', download: 'Download', installation: 'Installation und Update',
  usage: 'Nutzung', settings: 'Einstellungen', lists: 'Sperrlisten auswählen', websites: 'Webseiten schützen', router: 'AutoBan auf dem Router (SRM)',
  security: 'Sicherheit', limits: 'Was AutoBan schützt', help: 'Hilfe', faq: 'Fragen und Fehlersuche',
  changelog: 'Änderungsprotokoll', issues: 'Problem melden'
}

const nav = (p: string, l: Labels): DefaultTheme.NavItem[] => [
  { text: l.guide, link: `${p}/guide/installation`, activeMatch: `^${p}/guide/` },
  { text: l.security, link: `${p}/security` },
  { text: l.help, link: `${p}/help/faq`, activeMatch: `^${p}/help/` },
  { text: l.download, link: `${p}/download` }
]

const sidebar = (p: string, l: Labels, routerAnchor: string): DefaultTheme.SidebarItem[] => [
  { text: l.start, items: [
    { text: l.download, link: `${p}/download` },
    { text: l.installation, link: `${p}/guide/installation` }
  ] },
  { text: l.usage, items: [
    { text: l.settings, link: `${p}/guide/settings` },
    { text: l.lists, link: `${p}/guide/lists` },
    { text: l.websites, link: `${p}/guide/web-protection` },
    { text: l.router, link: `${p}/guide/settings#${routerAnchor}` }
  ] },
  { text: l.security, items: [{ text: l.limits, link: `${p}/security` }] },
  { text: l.help, items: [
    { text: l.faq, link: `${p}/help/faq` },
    { text: l.changelog, link: `${repo}/blob/master/spk/CHANGELOG_HISTORY` },
    { text: l.issues, link: `${repo}/issues` }
  ] }
]

const edit = `${repo}/edit/master/docs/:path`

export default defineConfig({
  title: 'AutoBan',
  base,
  cleanUrls: true,
  sitemap: { hostname: siteUrl },
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: `${base}logo.svg` }],
    ['meta', { name: 'theme-color', content: '#154889' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'AutoBan' }],
    ['meta', { property: 'og:image', content: `${siteUrl}logo.png` }]
  ],
  // Tell search engines which pages are translations of each other.
  transformHead({ pageData }) {
    if (pageData.isNotFound || pageData.relativePath === '404.md') return
    const path = pageData.relativePath.replace(/^de\//, '').replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '')
    const own = siteUrl + (pageData.relativePath.startsWith('de/') ? 'de/' : '') + path
    return [
      ['link', { rel: 'canonical', href: own }],
      ['link', { rel: 'alternate', hreflang: 'en', href: siteUrl + path }],
      ['link', { rel: 'alternate', hreflang: 'de', href: `${siteUrl}de/${path}` }],
      ['link', { rel: 'alternate', hreflang: 'x-default', href: siteUrl + path }],
      ['meta', { property: 'og:url', content: own }],
      ['meta', { property: 'og:title', content: pageData.title || 'AutoBan' }],
      ['meta', { property: 'og:description', content: pageData.description }]
    ]
  },
  locales: {
    root: {
      label: 'English', lang: 'en-US',
      description: 'AutoBan keeps known attackers away from your Synology by importing current IP block lists automatically.',
      themeConfig: {
        nav: nav('', en), sidebar: sidebar('', en, 'router'),
        editLink: { pattern: edit, text: 'Edit this page on GitHub' },
        outline: { level: [2, 3] },
        footer: { message: `Source code on <a href="${repo}">GitHub</a>. AutoBan is not a Synology product.` }
      }
    },
    de: {
      label: 'Deutsch', lang: 'de-DE', link: '/de/',
      description: 'AutoBan hält bekannte Angreifer von deiner Synology fern und importiert dafür automatisch aktuelle IP-Sperrlisten.',
      themeConfig: {
        nav: nav('/de', de), sidebar: sidebar('/de', de, 'router'),
        editLink: { pattern: edit, text: 'Diese Seite auf GitHub bearbeiten' },
        outline: { level: [2, 3], label: 'Auf dieser Seite' },
        docFooter: { prev: 'Zurück', next: 'Weiter' },
        darkModeSwitchLabel: 'Darstellung', lightModeSwitchTitle: 'Helles Design', darkModeSwitchTitle: 'Dunkles Design',
        sidebarMenuLabel: 'Menü', returnToTopLabel: 'Nach oben', langMenuLabel: 'Sprache wechseln', skipToContentLabel: 'Zum Inhalt springen',
        notFound: { title: 'Seite nicht gefunden', quote: 'Diese Seite gibt es nicht oder nicht mehr.', linkLabel: 'Zur Startseite', linkText: 'Zur Startseite' },
        footer: { message: `Quellcode auf <a href="${repo}">GitHub</a>. AutoBan ist kein Produkt von Synology.` }
      }
    }
  },
  themeConfig: {
    logo: { src: '/logo.svg', alt: '' },
    socialLinks: [{ icon: 'github', link: repo }],
    search: {
      provider: 'local',
      options: { locales: { de: { translations: {
        button: { buttonText: 'Suchen', buttonAriaLabel: 'Suchen' },
        modal: {
          displayDetails: 'Details anzeigen', resetButtonTitle: 'Suche zurücksetzen', backButtonTitle: 'Suche schließen',
          noResultsText: 'Keine Ergebnisse für',
          footer: { selectText: 'auswählen', navigateText: 'navigieren', closeText: 'schließen' }
        }
      } } } }
    }
  }
})
