<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useData } from 'vitepress'
import { repo, repoApi } from '../site'

// Version, date and links come from the latest GitHub release at runtime,
// so a new release needs no change to the website.
const RELEASES = `${repo}/releases`

type Asset = { name: string; browser_download_url: string }
type Release = { tag_name: string; published_at: string; assets: Asset[] }

defineProps<{ compact?: boolean }>()
const { lang } = useData()
const de = computed(() => lang.value.startsWith('de'))
const release = ref<Release>()
const failed = ref(false)

const systems = [
  { key: 'DSM7', name: 'DSM 7', en: 'NAS with DSM 7', de: 'NAS mit DSM 7' },
  { key: 'DSM6', name: 'DSM 6', en: 'NAS with DSM 6', de: 'NAS mit DSM 6' },
  { key: 'SRM', name: 'SRM', en: 'Router with SRM 1.2 or later', de: 'Router mit SRM ab 1.2' }
]
const rows = computed(() => systems.map((s) => {
  const asset = release.value?.assets.find((a) => a.name.startsWith(`AutoBan_${s.key}_`) && a.name.endsWith('.spk'))
  return { ...s, href: asset?.browser_download_url ?? RELEASES }
}))
const meta = computed(() => {
  if (!release.value) return ''
  const d = new Date(release.value.published_at)
  const date = isNaN(d.getTime()) ? '' : d.toLocaleDateString(lang.value, { dateStyle: 'long' })
  const v = `Version ${release.value.tag_name.replace(/^v/, '')}`
  return date ? `${v}, ${de.value ? 'vom' : 'released'} ${date}` : v
})
const label = (name: string) => de.value ? `Für ${name} herunterladen` : `Download for ${name}`

onMounted(async () => {
  try {
    const res = await fetch(`${repoApi}/releases/latest`)
    if (!res.ok) throw new Error(String(res.status))
    const data = await res.json()
    if (!Array.isArray(data.assets)) throw new Error('unexpected format')
    release.value = data
  } catch {
    failed.value = true
  }
})
</script>

<template>
  <div class="dl" :class="{ compact }">
    <template v-if="compact">
      <div class="actions">
        <a class="btn light" :href="rows[0].href">{{ label(rows[0].name) }}</a>
        <slot />
      </div>
      <p class="also">
        {{ de ? 'Auch für' : 'Also for' }}
        <a :href="rows[1].href">{{ de ? rows[1].de : rows[1].en }}</a>
        {{ de ? 'und' : 'and' }}
        <a :href="rows[2].href">{{ de ? rows[2].de : rows[2].en }}</a>
      </p>
    </template>
    <template v-else>
      <ul>
        <li v-for="r in rows" :key="r.key">
          <span>{{ de ? r.de : r.en }}</span>
          <a class="btn" :href="r.href">{{ label(r.name) }}</a>
        </li>
      </ul>
      <p v-if="failed" role="status">{{ de
        ? 'Die aktuelle Version konnte nicht abgerufen werden. Die Buttons führen zur Übersicht auf GitHub.'
        : 'The current version could not be loaded. The buttons lead to the overview on GitHub.' }}</p>
      <p v-else class="dl-meta">{{ meta || '\u00a0' }}</p>
      <p><a :href="RELEASES">{{ de ? 'Alle Versionen auf GitHub' : 'All versions on GitHub' }}</a></p>
    </template>
  </div>
</template>
