import DefaultTheme from 'vitepress/theme-without-fonts'
import type { Theme } from 'vitepress'
import '@fontsource-variable/overpass/index.css'
import HomePage from './HomePage.vue'
import DownloadLinks from './DownloadLinks.vue'
import FilterRoute from './FilterRoute.vue'
import './style.css'

export default {
  extends: DefaultTheme,
  enhanceApp({ app }) {
    app.component('HomePage', HomePage)
    app.component('DownloadLinks', DownloadLinks)
    app.component('FilterRoute', FilterRoute)
  }
} satisfies Theme
