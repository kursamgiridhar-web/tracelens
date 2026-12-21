import { afterEach, describe, expect, it, vi } from 'vitest'
import { apiRequest } from './api'

describe('API upstream errors', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('explains an HTML reverse-proxy failure without masking JSON API errors', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('<html>bad gateway</html>', {
      status: 502,
      headers: { 'content-type': 'text/html' },
    })))

    await expect(apiRequest('/api/v1/health')).rejects.toThrow(
      'TraceLens backend is temporarily unavailable (HTTP 502). Check BACKEND_ORIGIN and the Railway backend health.',
    )
  })
})
