import { expect, test } from '@playwright/test'
import { existsSync, readFileSync } from 'node:fs'

const envPath = '../.local/observability.env'
const configured = existsSync(envPath)
  ? Object.fromEntries(readFileSync(envPath, 'utf8').split(/\r?\n/)
    .filter(line => line && line.includes('='))
    .map(line => { const index = line.indexOf('='); return [line.slice(0, index), line.slice(index + 1)] })) as Record<string, string>
  : {}

test.skip(!configured.TRACELENS_DEMO_PASSWORD, 'requires a provisioned live observability workspace')

test('workspace displays Alertmanager incidents and real provider telemetry with Grafana context', async ({ page }) => {
  test.setTimeout(90_000)
  await page.goto('/')
  await page.getByLabel('Organization slug').fill(configured.LIVE_LAB_ORG_SLUG)
  await page.getByLabel('Email').fill(configured.TRACELENS_DEMO_EMAIL)
  await page.getByLabel('Password').fill(configured.TRACELENS_DEMO_PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()

  await page.getByRole('button', { name: 'Alerts' }).click()
  await expect(page.getByText('Orders API database connection pool is exhausted')).toBeVisible({ timeout: 30_000 })
  await expect(page.getByText(/alertmanager-live-lab/).first()).toBeVisible()

  await page.getByRole('button', { name: 'Telemetry' }).click()
  await page.getByRole('button', { name: 'Query telemetry sources' }).click()
  for (const source of ['prometheus', 'tempo', 'loki', 'otlp']) {
    const card = page.locator('.tl-provider-card').filter({ has: page.getByText(source, { exact: true }) })
    await expect(card).toBeVisible()
    await expect(card.getByText('connected', { exact: true })).toBeVisible({ timeout: 30_000 })
  }
  const dashboard = page.getByRole('link', { name: 'Open scoped Grafana dashboard ↗' })
  await expect(dashboard).toHaveAttribute('href', /d\/tracelens-live\?.*var-organization_id/)

  await page.getByRole('button', { name: 'Investigations' }).click()
  await page.getByRole('button', { name: 'Load investigation history' }).click()
  const investigation = page.locator('.tl-insight-strip').first()
  await expect(investigation).toBeVisible()
  await expect(page.getByText(/Telemetry references: .*prometheus:/).first()).toBeVisible()
  await expect(page.getByText(/Telemetry references: .*tempo:/).first()).toBeVisible()
  await expect(page.getByText(/Telemetry references: .*loki:/).first()).toBeVisible()
})
