import { readFileSync } from 'node:fs'

import { defineConfig } from 'vitest/config'

// The page names the package version that it runs. Read it from the lockfile, so that
// a dependency update cannot leave an old number on the page.
const lockfile = JSON.parse(readFileSync(new URL('./package-lock.json', import.meta.url), 'utf8'))
const kpqcVersion: string = lockfile.packages['node_modules/@killd21/kpqc'].version

export default defineConfig({
  base: '/crypto-lab-kpqc-pair/',
  define: { __KPQC_VERSION__: JSON.stringify(kpqcVersion) },
  test: {
    include: ['src/**/*.test.ts'],
  },
})