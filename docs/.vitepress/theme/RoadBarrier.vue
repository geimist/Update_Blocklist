<script setup lang="ts">
import { computed, ref } from 'vue'
import { useData } from 'vitepress'

// Road and barrier from the AutoBan logo. Listed addresses (red, cross) are turned
// away, unlisted ones (green, tick) pass. Without `animated` it is a still image.
defineProps<{ animated?: boolean }>()
const { lang } = useData()
const paused = ref(false)
const t = computed(() => lang.value.startsWith('de') ? {
  alt: 'Eine Straße führt zu einem NAS. An der Schranke wird eine gelistete Adresse abgewiesen, eine nicht gelistete darf passieren.',
  listed: 'gelistet: abgewiesen', unlisted: 'nicht gelistet: darf passieren', pause: 'Animation anhalten', play: 'Animation abspielen'
} : {
  alt: 'A road leads to a NAS. At the barrier, a listed address is turned away and an unlisted one may pass.',
  listed: 'listed: turned away', unlisted: 'not listed: may pass', pause: 'Pause animation', play: 'Play animation'
})
</script>

<template>
  <figure class="road" :class="{ animated, paused }">
    <svg viewBox="0 0 440 440" role="img" :aria-label="t.alt">
      <polygon class="surface" points="172,82 268,82 424,440 16,440" />
      <g class="marks">
        <polygon points="218.5,96 221.5,96 222,116 218,116" />
        <polygon points="217.8,130 222.2,130 223,158 217,158" />
        <polygon points="216.4,232 223.6,232 224.6,268 215.4,268" />
        <polygon points="215,294 225,294 226.4,340 213.6,340" />
        <polygon points="213,372 227,372 229,430 211,430" />
      </g>
      <g class="nas">
        <rect x="166" y="14" width="108" height="64" rx="7" />
        <rect v-for="i in 4" :key="i" class="bay" :x="156 + i * 20" y="24" width="15" height="38" rx="2" />
        <circle cx="258" cy="69" r="2.6" />
      </g>
      <g class="dot go"><g><circle r="19" /><path d="M-8 1 L-2.5 7 L8.5 -6" /></g></g>
      <g class="arm">
        <rect x="96" y="193" width="248" height="14" rx="4" />
        <path d="M128 200h26M178 200h18M244 200h18M286 200h26" />
        <circle cx="220" cy="200" r="23" />
        <rect class="bar" x="206" y="195.5" width="28" height="9" rx="1.5" />
      </g>
      <rect class="post" x="84" y="180" width="18" height="50" rx="3" />
      <g class="dot stop one"><g><circle r="19" /><path d="M-6.5 -6.5 L6.5 6.5 M6.5 -6.5 L-6.5 6.5" /></g></g>
      <g class="dot stop two"><g><circle r="19" /><path d="M-6.5 -6.5 L6.5 6.5 M6.5 -6.5 L-6.5 6.5" /></g></g>
    </svg>
    <figcaption>
      <span><svg class="key stop" viewBox="-10 -10 20 20" aria-hidden="true"><circle r="9" /><path d="M-3.4 -3.4 L3.4 3.4 M3.4 -3.4 L-3.4 3.4" /></svg>{{ t.listed }}</span>
      <span><svg class="key go" viewBox="-10 -10 20 20" aria-hidden="true"><circle r="9" /><path d="M-4 .5 L-1.2 3.4 L4.2 -3" /></svg>{{ t.unlisted }}</span>
      <button v-if="animated" type="button" @click="paused = !paused">{{ paused ? t.play : t.pause }}</button>
    </figcaption>
  </figure>
</template>

<style scoped>
.road { margin: 0; min-width: 0; }
.road > svg { display: block; width: 100%; max-width: 460px; margin: 0 auto; }
.surface { fill: #fff; }
.marks { fill: #154889; }
.nas rect { fill: #0b2a52; stroke: #fff; stroke-width: 3; }
.nas .bay { fill: #dbe6f4; stroke: none; }
.nas circle { fill: #58d38c; }
.post { fill: #0b2a52; stroke: #fff; stroke-width: 3; }
.arm rect, .arm circle { fill: #dc2626; stroke: #fff; stroke-width: 3; }
.arm path { fill: none; stroke: #fff; stroke-width: 8; }
.arm .bar { fill: #fff; stroke: none; }
.dot circle { stroke: #fff; stroke-width: 3; }
.dot path, .key path { fill: none; stroke: #fff; stroke-width: 4.5; stroke-linecap: round; stroke-linejoin: round; }
.stop circle { fill: #dc2626; }
.go circle { fill: #15803d; }

/* Still image, also used for reduced motion */
.arm { transform-origin: 93px 200px; }
.dot.one { transform: translate(220px, 262px) scale(.95); }
.dot.two { transform: translate(150px, 390px) scale(1.25); }
.dot.go { transform: translate(220px, 122px) scale(.6); }

figcaption { display: flex; flex-wrap: wrap; justify-content: center; align-items: center; gap: 6px 20px; margin-top: 16px; font-size: 15px; }
figcaption span { display: inline-flex; align-items: center; gap: 8px; }
.key { width: 20px; height: 20px; flex: none; }
.key circle { stroke: #fff; stroke-width: 1.5; }
.key path { stroke-width: 2.4; }
button { padding: 4px 6px; color: #fff; text-decoration: underline; text-underline-offset: 3px; }
button:focus-visible { outline: 3px solid #fff; outline-offset: 2px; }

@media (prefers-reduced-motion: no-preference) {
  .animated .dot.one { animation: turn-away-right 14s infinite both; }
  .animated .dot.two { animation: turn-away-left 14s infinite both; }
  .animated .dot.go { animation: pass 14s infinite both; }
  .animated .arm { animation: lift 14s infinite both; }
  .animated.paused :is(.dot.one, .dot.two, .dot.go, .arm) { animation-play-state: paused; }
}
@media (prefers-reduced-motion: reduce) { button { display: none; } }

/* One 14 s sequence: red is turned away, green passes, red is turned away */
@keyframes turn-away-right {
  0% { transform: translate(220px, 480px) scale(1.4); opacity: 1; animation-timing-function: cubic-bezier(.2, .6, .4, 1); }
  15% { transform: translate(220px, 252px) scale(.9); animation-timing-function: ease-out; }
  17% { transform: translate(220px, 266px) scale(.93); }
  21% { transform: translate(220px, 266px) scale(.93); opacity: 1; animation-timing-function: ease-in; }
  32% { transform: translate(400px, 440px) scale(1.3); opacity: 0; }
  100% { transform: translate(400px, 480px) scale(1.3); opacity: 0; }
}
@keyframes pass {
  0%, 28% { transform: translate(220px, 480px) scale(1.4); opacity: 1; animation-timing-function: cubic-bezier(.2, .6, .4, 1); }
  43% { transform: translate(220px, 268px) scale(.95); }
  47% { transform: translate(220px, 268px) scale(.95); animation-timing-function: cubic-bezier(.4, 0, .5, 1); }
  60% { transform: translate(220px, 96px) scale(.45); opacity: 1; }
  63%, 100% { transform: translate(220px, 78px) scale(.35); opacity: 0; }
}
@keyframes turn-away-left {
  0%, 62% { transform: translate(220px, 480px) scale(1.4); opacity: 1; animation-timing-function: cubic-bezier(.2, .6, .4, 1); }
  77% { transform: translate(220px, 252px) scale(.9); animation-timing-function: ease-out; }
  79% { transform: translate(220px, 266px) scale(.93); }
  83% { transform: translate(220px, 266px) scale(.93); opacity: 1; animation-timing-function: ease-in; }
  94%, 100% { transform: translate(40px, 440px) scale(1.3); opacity: 0; }
}
@keyframes lift {
  0%, 41% { transform: rotate(0); animation-timing-function: ease-in-out; }
  47%, 57% { transform: rotate(-78deg); animation-timing-function: ease-in-out; }
  64%, 100% { transform: rotate(0); }
}
</style>
