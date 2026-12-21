import { expect, test } from '@playwright/test'

test('engineer investigates and resolves an architecture-changed incident', async ({ page }) => {
  test.setTimeout(90_000)
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Welcome back' })).toBeVisible()
  await page.getByLabel('Organization slug').fill('tracelens-demo')
  await page.getByLabel('Email').fill('sre@tracelens.demo')
  const demoPassword = process.env.TRACE_LENS_DEMO_PASSWORD
  if (!demoPassword) throw new Error('Set TRACE_LENS_DEMO_PASSWORD for the seeded demo login')
  await page.getByLabel('Password').fill(demoPassword)
  await page.getByRole('button', { name: 'Sign in' }).click()

  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await page.getByRole('button', { name: /Incidents/ }).click()
  const browserIncident = page.getByRole('button', { name: /Browser verified pooler regression open/ })
  if (await browserIncident.count()) {
    await browserIncident.click()
  } else {
    await page.getByPlaceholder('Incident title').fill('Browser verified pooler regression')
    await page.getByPlaceholder('Impact and symptoms').fill('Synthetic demo incident created through the browser.')
    await page.getByRole('button', { name: 'Create incident' }).click()
    await expect(page.getByRole('heading', { name: 'Browser verified pooler regression' })).toBeVisible()
  }
  await page.getByLabel('Impacted service').selectOption({ label: 'orders-api · production' })

  await page.getByPlaceholder('Source / provider label').fill('Engineer observation')
  await page.getByPlaceholder('Runbook, ticket, log reference').fill('ticket://browser-demo/1')
  await page.getByPlaceholder('Evidence type').fill('operator_note')
  await page.getByPlaceholder('Observation or excerpt').fill('Connection retry pressure observed after migration.')
  await page.getByRole('button', { name: 'Attach unverified evidence' }).click()
  await page.getByRole('button', { name: 'Evidence', exact: true }).click()
  await expect(page.getByText('Engineer observation').first()).toBeVisible()
  await page.getByRole('button', { name: /Incidents/ }).click()

  await page.getByRole('button', { name: 'Run AI investigation' }).click()
  await expect(page.getByText('CONTRADICTED').first()).toBeVisible({ timeout: 60_000 })
  await expect(page.getByText(/Hindsight|local_only|unavailable|not_configured/i).first()).toBeVisible()
  await page.getByText('Deterministic explanation').click()
  await expect(page.getByText(/architecture_event_refs/).first()).toBeVisible()
  await expect(page.getByText(/evidence_refs/).first()).toBeVisible()

  await page.getByLabel('Impacted service').selectOption({ label: 'legacy-worker · production' })
  await page.getByRole('button', { name: 'Retrieve historical remediations' }).click()
  await expect(page.getByText('Bound PostgreSQL client connection pool')).toBeVisible()
  await page.getByRole('button', { name: 'Verify against current architecture' }).click()
  await expect(page.getByText('APPLICABLE').first()).toBeVisible()

  await page.getByPlaceholder('Confirmed root cause').fill('Historical pool sizing assumed direct PostgreSQL connections; current service uses PgBouncer transaction pooling.')
  await page.getByPlaceholder('Remediation performed').fill('Reviewed pooler transaction mode and set a bounded application-side pool.')
  await page.getByPlaceholder('Observed result').fill('Connection pressure returned to the expected range.')
  await page.getByPlaceholder('Operational lessons').fill('Verify the service architecture before reusing a historical remediation.')
  await page.getByRole('button', { name: 'Resolve incident & retain outcome' }).click()
  await expect(page.getByRole('button', { name: /Browser verified pooler regression resolved/ }).first()).toBeVisible({ timeout: 20_000 })
  await page.getByRole('button', { name: 'Post-mortems' }).click()
  await expect(page.getByText(/Historical pool sizing assumed direct PostgreSQL/).first()).toBeVisible()
  await page.getByRole('button', { name: 'Experience memory' }).click()
  await expect(page.getByText(/confirmed incident outcomes/i)).toBeVisible()
})
