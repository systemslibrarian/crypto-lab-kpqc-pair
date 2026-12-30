/**
 * §4.1b/c/d cross-checks: every claim this lab makes on screen, verified
 * against the page's own real verifiers rather than against a fixture of what
 * the page was expected to print.
 *
 * These run against the production build (see `playwright.config.ts`), so the
 * WASM these tests drive is the WASM a visitor gets.
 */
import { readFileSync } from 'node:fs'

import { expect, test, type Page } from '@playwright/test'

// Faults are confined to a fresh test page's real WASM boundary. No production
// hooks or replacement crypto outputs are added to the lesson.
async function observeEngine(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const review = { mode: 'normal', checks: 0 }
    Object.defineProperty(window, '__kpqcReview', { value: review })
    const wrap = (result: any): any => {
      const instance = result.instance ?? result
      const exports = { ...instance.exports }
      // q maps to AIMer-128f verify / NTRU+768 decapsulate in 0.2.0 and 0.2.1.
      const check = exports.q
      exports.q = (...args: number[]): number => {
        review.checks += 1
        if (review.mode === 'interrupt') throw new Error('isolated engine interruption')
        if (review.mode === 'reject') return -1
        return check(...args)
      }
      const keygen = exports.n
      exports.n = (...args: number[]): number => {
        const rc = keygen(...args)
        if (review.mode === 'wrong-image') {
          const memory = new Uint8Array(exports.h.buffer)
          memory[args[0]! + 16] = memory[args[0]! + 16]! ^ 1
        }
        return rc
      }
      const replaced = { exports }
      return result.instance ? { ...result, instance: replaced } : replaced
    }
    const instantiate = WebAssembly.instantiate.bind(WebAssembly)
    WebAssembly.instantiate = (async (...args: any[]) =>
      wrap(await (instantiate as any)(...args))) as typeof WebAssembly.instantiate
    const streaming = WebAssembly.instantiateStreaming.bind(WebAssembly)
    WebAssembly.instantiateStreaming = async (...args) => wrap(await streaming(...args))
  })
  await page.reload()
}

async function engineMode(page: Page, mode: string): Promise<void> {
  await page.evaluate((value) => {
    ;(window as any).__kpqcReview.mode = value
  }, mode)
}

test.beforeEach(async ({ page }) => {
  page.setDefaultTimeout(20_000)
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.goto('.')
})

// ── INV-1 / INV-2: the AIMer round trip and the computed image ──────────────

test('AIMer signs and verifies, and the computed AIM2 image equals the public key image', async ({
  page,
}) => {
  await page.locator('#aimer-run').click()
  await expect(page.locator('#aimer-status')).toContainText('VERIFIED')
  await expect(page.locator('#aimer-status')).toHaveAttribute('data-verdict', 'pass')

  // INV-2: this checks the honest signer's preimage, not every accepted proof.
  // The left side is this lab's own AIM2 evaluation in TypeScript; the right is
  // the image the reference WASM put in the public key. They are produced by
  // completely separate code paths, so an equal pair is a real cross-check.
  const computed = await page.locator('#aim-computed').innerText()
  const published = await page.locator('#aim-public').innerText()
  expect(computed).toBe(published)
  // Guard against the degenerate pass where both sides render empty.
  expect(computed).toMatch(/^[0-9a-f]{32}$/)

  // The transcript view slices the signature into its real per-repetition
  // proof blocks — 33 of them, one per MPC execution.
  await expect(page.locator('#aimer-parties [role="listitem"]')).toHaveCount(33)
  await expect(page.locator('#aimer-repetition-count')).toHaveText('33')
  await expect(page.locator('#aimer-party-count')).toHaveText('16')
  await expect(page.locator('#aimer-repetition-size')).toHaveText('176 B')
})

// §1.6: a reduced view must not imply soundness it does not have. The pane must
// say plainly that it does NOT decode which party is hidden, because the
// reference package ships WASM only and that expansion cannot be confirmed.
test('the transcript view disclaims the hidden-party index it does not decode', async ({ page }) => {
  await page.locator('#aimer-run').click()
  await expect(page.locator('#aimer-status')).toContainText('VERIFIED')

  const caveat = page.locator('#aimer-transcript-caveat')
  await expect(caveat).toBeVisible()
  await expect(caveat).toContainText('not decoded here')

  // The cells must be labelled as proof blocks, NOT as party indices — the
  // wording this lab used before it could back the claim up.
  const firstCell = page.locator('#aimer-parties [role="listitem"]').first()
  await expect(firstCell).toHaveAttribute('title', /proof bytes/)
  await expect(firstCell).not.toHaveAttribute('title', /remains hidden/)
})

// ── INV-3: both tamper rejection paths, against the page's real verifiers ────

test('a tampered AIMer signature is rejected by the real verifier', async ({ page }) => {
  await page.locator('#aimer-run').click()
  await expect(page.locator('#aimer-status')).toContainText('VERIFIED')

  await page.locator('#aimer-tamper').click()
  await expect(page.locator('#aimer-status')).toContainText('REJECTED')
  await expect(page.locator('#aimer-status')).toHaveAttribute('data-verdict', 'fail')
  // The rejection names where the bit was flipped, so the claim is specific.
  await expect(page.locator('#aimer-status')).toContainText('repetition')
  // §1.5: an accepted tamper is the alarm state and must never appear.
  await expect(page.locator('#panel-aimer [data-verdict="alarm"]')).toHaveCount(0)
})

test('a tampered NTRU+ ciphertext fails decapsulation, fail-closed', async ({ page }) => {
  await page.locator('#tab-ntruplus').click()
  await page.locator('#ntru-run').click()
  await expect(page.locator('#ntru-status')).toContainText('MATCH')
  const originalCiphertext = await page.locator('#ntru-ct').innerText()
  const originalSecret = await page.locator('#ntru-recipient').innerText()

  await page.locator('#ntru-tamper').click()
  await expect(page.locator('#ntru-status')).toContainText('REJECTED')
  await expect(page.locator('#ntru-status')).toHaveAttribute('data-verdict', 'fail')
  await expect(page.locator('#panel-ntruplus [data-verdict="alarm"]')).toHaveCount(0)
  await expect(page.locator('#ntru-ct')).not.toHaveText(originalCiphertext)
  await expect(page.locator('#ntru-recipient')).toHaveText('No shared secret returned')
  await expect(page.locator('#ntru-recipient')).not.toHaveText(originalSecret)
})

// ── INV-1: the NTRU+ round trip ─────────────────────────────────────────────

test('NTRU+ encapsulation and decapsulation agree on the shared secret', async ({ page }) => {
  await page.locator('#tab-ntruplus').click()
  await page.locator('#ntru-run').click()
  await expect(page.locator('#ntru-status')).toContainText('MATCH')
  await expect(page.locator('#ntru-status')).toHaveAttribute('data-verdict', 'pass')

  const sender = await page.locator('#ntru-sender').innerText()
  const recipient = await page.locator('#ntru-recipient').innerText()
  expect(recipient).toBe(sender)
  // A 32-byte shared secret, fully printed — not a truncated display that could
  // match on its visible prefix alone.
  expect(sender).toMatch(/^[0-9a-f]{64}$/)
})

test('the ring view applies the real NTRU+768 trinomial relation', async ({ page }) => {
  await page.locator('#tab-ntruplus').click()
  // X^767 * X^1 = X^768, which reduces once to X^384 - 1.
  await expect(page.locator('#ring-equation')).toContainText('X^768')
  await expect(page.locator('#ring-equation')).toContainText('-1 + X^384')

  // X^700 * X^500 = X^1200 needs the reduction applied TWICE: X^1200 -> X^816
  // - X^432, then X^816 -> X^432 - X^48, leaving -X^48 once X^432 cancels.
  await page.locator('#ring-left').fill('700')
  await page.locator('#ring-right').fill('500')
  await page.locator('#ring-run').click()
  await expect(page.locator('#ring-equation')).toContainText('X^1200')
  await expect(page.locator('#ring-equation')).toContainText('-X^48')
  await expect(page.locator('#ring-equation')).toContainText('mod 3457')
})

// ── Stale-result retirement, and the same-value no-op ────────────────────────

test('editing the message retires a stale proof instead of leaving it on screen', async ({
  page,
}) => {
  await page.locator('#aimer-run').click()
  await expect(page.locator('#aimer-status')).toContainText('VERIFIED')
  await expect(page.locator('#aimer-results')).toBeVisible()

  await page.locator('#aimer-message').fill('a different message entirely')
  await expect(page.locator('#aimer-results')).toBeHidden()
  await expect(page.locator('#aimer-status')).toContainText('retired')
  // The tamper control must go dead with the proof it was going to tamper with.
  await expect(page.locator('#aimer-tamper')).toBeDisabled()
})

test('rewriting the message to the same value is a no-op, not a retirement', async ({ page }) => {
  await page.locator('#aimer-run').click()
  await expect(page.locator('#aimer-status')).toContainText('VERIFIED')
  const computedBefore = await page.locator('#aim-computed').innerText()

  const message = await page.locator('#aimer-message').inputValue()
  await page.locator('#aimer-message').fill(message)

  await expect(page.locator('#aimer-results')).toBeVisible()
  await expect(page.locator('#aimer-status')).toContainText('VERIFIED')
  await expect(page.locator('#aimer-tamper')).toBeEnabled()
  // The standing proof is the SAME one, not silently recomputed.
  expect(await page.locator('#aim-computed').innerText()).toBe(computedBefore)
})

test('editing a message while first signing retires the pending result', async ({ page }) => {
  await observeEngine(page)
  let release!: () => void
  const held = new Promise<void>((resolve) => { release = resolve })
  let requested = false
  await page.route('**/assets/aimer-*.js', async (route) => {
    requested = true
    await held
    await route.continue()
  })
  await page.locator('#aimer-run').click()
  await expect.poll(() => requested).toBe(true)
  await page.locator('#aimer-message').fill('Edited during the original signing operation')
  release()
  await page.waitForFunction(() => (window as any).__kpqcReview.checks > 0)
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())))
  await expect(page.locator('#aimer-status')).toContainText('retired')
  await expect(page.locator('#aimer-status')).toHaveAttribute('data-verdict', 'neutral')
  await expect(page.locator('#aimer-results')).toBeHidden()
  await expect(page.locator('#aimer-tamper')).toBeDisabled()
  await expect(page.locator('#aimer-run')).toBeEnabled()
  // The edited text can then obtain its own fresh proof.
  await page.locator('#aimer-run').click()
  await expect(page.locator('#aimer-status')).toHaveAttribute('data-verdict', 'pass')
})

test('same-value input while signing preserves the pending proof', async ({ page }) => {
  let release!: () => void
  const held = new Promise<void>((resolve) => { release = resolve })
  let requested = false
  await page.route('**/assets/aimer-*.js', async (route) => {
    requested = true
    await held
    await route.continue()
  })
  const message = await page.locator('#aimer-message').inputValue()
  await page.locator('#aimer-run').click()
  await expect.poll(() => requested).toBe(true)
  await page.locator('#aimer-message').fill(message)
  release()
  await expect(page.locator('#aimer-status')).toHaveAttribute('data-verdict', 'pass')
  await expect(page.locator('#aimer-results')).toBeVisible()
})

for (const scheme of ['aimer', 'ntru']) {
  test(`${scheme} engine interruption is NOT CHECKED and can be retried`, async ({ page }) => {
    await observeEngine(page)
    if (scheme === 'ntru') await page.locator('#tab-ntruplus').click()
    await page.locator(`#${scheme}-run`).click()
    await expect(page.locator(`#${scheme}-status`)).toHaveAttribute('data-verdict', 'pass')
    await engineMode(page, 'interrupt')
    await page.locator(`#${scheme}-tamper`).click()
    await expect(page.locator(`#${scheme}-status`)).toContainText('NOT CHECKED')
    await expect(page.locator(`#${scheme}-status`)).not.toContainText('REJECTED')
    await expect(page.locator(`#${scheme}-status`)).toContainText('isolated engine interruption')
    if (scheme === 'ntru') await expect(page.locator('#ntru-recipient')).toHaveText('Not checked')
    await engineMode(page, 'normal')
    await page.locator(`#${scheme}-tamper`).click()
    await expect(page.locator(`#${scheme}-status`)).toContainText('REJECTED')
  })
}

for (const [fault, comparison] of [['reject', '='], ['wrong-image', '≠']]) {
  test(`AIMer ${fault} keeps the comparison and explanatory verdict honest`, async ({ page }) => {
    await observeEngine(page)
    await engineMode(page, fault!)
    await page.locator('#aimer-run').click()
    await expect(page.locator('#aimer-status')).toHaveAttribute('data-verdict', 'alarm')
    await expect(page.locator('#aim-compare')).toHaveText(comparison!)
    await expect(page.locator('#aimer-negative-claim')).not.toContainText('accepts this honest signature')
    await expect(page.locator('#aimer-negative-claim')).toContainText('Even when')
  })
}

// ── Hidden panel integrity ──────────────────────────────────────────────────

test('exactly one panel is reachable and hidden panels never paint', async ({ page }) => {
  // All three panes render eagerly at load, so the hidden ones hold real
  // content at all times — `hidden` is the only thing keeping them off screen.
  for (const id of ['aimer', 'ntruplus', 'set']) {
    await page.locator(`#tab-${id}`).click()
    await expect(page.locator(`#tab-${id}`)).toHaveAttribute('aria-selected', 'true')
    await expect(page.locator('[role="tabpanel"]:visible')).toHaveCount(1)

    const painted = await page.$$eval('[hidden]', (elements) =>
      elements
        .filter((element) => getComputedStyle(element).display !== 'none')
        .map((element) => `${element.tagName.toLowerCase()}#${element.id}`),
    )
    expect(painted, `[hidden] must not paint while ${id} is active`).toEqual([])

    // A hidden pane must also be out of the tab order, or a keyboard reader
    // walks into controls that are not on screen.
    const reachable = await page.$$eval(
      '[role="tabpanel"][hidden] button, [role="tabpanel"][hidden] input, [role="tabpanel"][hidden] textarea',
      (elements) => elements.filter((element) => (element as HTMLElement).checkVisibility()).length,
    )
    expect(reachable, `no focusable control in a hidden pane while ${id} is active`).toBe(0)
  }
})

// ── INV-5: the negative claims, tied to successful fixtures ─────────────────
//
// The point of INV-5 is that the honest limitation stays on screen at the
// moment the lab is most persuasive — beside a green verdict, not tucked into a
// document nobody opens. Each of these asserts the success FIRST and then the
// standing caveat, so the caveat cannot be satisfied by a page that simply
// failed to run.

test('the AIMer success keeps its no-hardness-proof caveat on screen', async ({ page }) => {
  await page.locator('#aimer-run').click()
  await expect(page.locator('#aimer-status')).toHaveAttribute('data-verdict', 'pass')

  const warning = page.locator('#aimer-research-warning')
  await expect(warning).toBeVisible()
  await expect(warning).toContainText('public-key-only forgeries')
  await expect(warning).toContainText('not yet been independently reproduced')
  await expect(warning.locator('a').first()).toHaveAttribute('href', 'https://eprint.iacr.org/2026/2235')
  await expect(warning.locator('a').nth(1)).toHaveAttribute('href', 'https://eprint.iacr.org/2026/903')
  await expect(warning).toContainText('not a practical break of a single honestly generated AIMer-128f key')
  const claim = page.locator('#aimer-negative-claim')
  await expect(claim).toBeVisible()
  await expect(claim).toContainText('not a proof that AIM2 is one-way')
  await expect(claim).toContainText('not production crypto')
  await expect(claim).toContainText('does not establish knowledge of a valid preimage')
  // Nothing in the pane is failing: the caveat stands beside a clean run.
  await expect(page.locator('#panel-aimer .verdict-fail, #panel-aimer .verdict-alarm')).toHaveCount(0)
})

test('the NTRU+ success keeps its no-hardness-proof caveat on screen', async ({ page }) => {
  await page.locator('#tab-ntruplus').click()
  await page.locator('#ntru-run').click()
  await expect(page.locator('#ntru-status')).toHaveAttribute('data-verdict', 'pass')

  await expect(page.locator('#ntru-key-size')).toHaveText('2336')
  await expect(page.locator('#ntru-key-layout')).toContainText('two 1,152-byte polynomials followed by a 32-byte hash')
  const claim = page.locator('#ntru-negative-claim')
  await expect(claim).toBeVisible()
  await expect(claim).toContainText('does not prove the NTRU problem is hard')
  await expect(claim).toContainText('less cross-implementation-scrutinized')
  await expect(page.locator('#panel-ntruplus .verdict-fail, #panel-ntruplus .verdict-alarm')).toHaveCount(0)
})

test('the family tree carries the scrutiny caveat beside all four algorithms', async ({ page }) => {
  await page.locator('#tab-set').click()
  await expect(page.locator('.family-node')).toHaveCount(4)

  const claim = page.locator('#set-negative-claim')
  await expect(claim).toBeVisible()
  await expect(claim).toContainText('less cross-implementation scrutiny than NIST')
  await expect(claim).toContainText('do not establish the underlying hardness assumptions')
})

// ── The KAT badges are claims too ───────────────────────────────────────────

test('both panes advertise the pinned KAT record the unit suite reproduces', async ({ page }) => {
  await expect(page.locator('[data-kat="aimer-128f-0"]')).toContainText('KAT #0 pinned')
  await page.locator('#tab-ntruplus').click()
  await expect(page.locator('[data-kat="ntruplus-768-0"]')).toContainText('KAT #0 pinned')
})

test('research note is visible and preserves the attack-model limits', async ({ page }) => {
  await page.goto('.')
  await page.locator('#tab-ntruplus').click()
  const note = page.locator('#ntru-module-research')
  await expect(note).toBeVisible()
  await expect(note.locator('a')).toHaveAttribute('href', 'https://eprint.iacr.org/2026/2527')
  await expect(note).toContainText('preprint')
  await expect(note).toContainText('Core-SVP')
  await expect(note).toContainText('not demonstrated production-key recovery')
})

test('the source note names the package version that is installed', async ({ page }) => {
  const installed = JSON.parse(
    readFileSync(new URL('../node_modules/@killd21/kpqc/package.json', import.meta.url), 'utf8'),
  ).version
  await expect(page.locator('#aimer-source')).toContainText(`@killd21/kpqc@${installed}`)
})
