import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import App from './App'

describe('TraceLens application shell', () => {
  afterEach(() => { cleanup(); sessionStorage.clear() })

  it('starts with the authenticated workspace entry instead of static incident fixtures', () => {
    render(<App />)
    expect(screen.getByRole('heading', { name: 'Welcome back' })).toBeTruthy()
    expect(screen.getByLabelText('Organization slug')).toBeTruthy()
    expect(screen.queryByText('Checkout latency spike')).toBeNull()
    expect(screen.queryByText('SYNTHETIC WORKSPACE')).toBeNull()
  })

  it('exposes organization registration from the sign-in page', () => {
    render(<App />)
    fireEvent.click(screen.getByRole('button', { name: 'Create an organization' }))
    expect(screen.getByRole('heading', { name: 'Create your workspace' })).toBeTruthy()
    expect(screen.getByLabelText('Organization name')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Create organization' })).toBeTruthy()
  })
})
