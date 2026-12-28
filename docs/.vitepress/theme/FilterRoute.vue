<script setup lang="ts">
import { computed } from 'vue'
import { useData } from 'vitepress'

const { lang } = useData()
const steps = computed(() => lang.value.startsWith('de') ? [
  ['Firewall', 'Lässt nur Länder durch, die du brauchst.'],
  ['Blockliste mit AutoBan', 'Weist gelistete Adressen aus diesen Ländern ab.'],
  ['Anmeldung', 'Starkes Passwort und zweiter Faktor.']
] : [
  ['Firewall', 'Lets only the countries through that you need.'],
  ['Block list with AutoBan', 'Turns away listed addresses from those countries.'],
  ['Sign-in', 'Strong password and second factor.']
])
</script>

<template>
  <ol class="route">
    <li v-for="[h, p] in steps" :key="h"><strong>{{ h }}</strong><span>{{ p }}</span></li>
  </ol>
</template>
