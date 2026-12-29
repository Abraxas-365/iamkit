// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { AuthProvider } from '@/lib/auth'
import App from '@/App'

const fetchMock = vi.fn()
const reload = vi.fn()
let signedIn = false
beforeEach(() => {
  signedIn = false
  localStorage.clear(); sessionStorage.clear()
  vi.stubGlobal('fetch', fetchMock)
  vi.stubGlobal('location', { ...window.location, reload })
  vi.stubGlobal('matchMedia', vi.fn().mockImplementation((query: string) => ({ matches: false, media: query, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  fetchMock.mockImplementation(async (url: string, init: RequestInit = {}) => {
    const path = url.replace('/management/v1', '').split('?')[0]
    if (path === '/login') signedIn = true
    if (path === '/login-options') return Response.json({ password: true, providers: [] })
    if (path === '/preferences') return init.method === 'PUT' ? new Response(null, { status: 204 }) : Response.json({ locale: null })
    if (!signedIn) return Response.json({ error: { message: 'management credential required' } }, { status: 401 })
    return Response.json(path === '/me' || path === '/login' ? { operator_id: 'op1', workspace_id: 'ws1', role: 'owner' } : [])
  })
})
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.resetAllMocks() })

const preferences = () => fetchMock.mock.calls.filter(([url]) => String(url).endsWith('/preferences')).map(([, init]) => init?.method === 'PUT' ? JSON.parse(init.body) : 'read')
async function signIn() {
  const user = userEvent.setup()
  await user.type(await screen.findByLabelText('Operator email'), 'ana@example.com')
  await user.type(screen.getByLabelText('Password'), 'Correct-Horse-2026')
  await user.click(screen.getByRole('button', { name: 'Sign in' }))
}

it('keeps the language picked on the sign-in page as the operator preference', async () => {
  render(<MemoryRouter initialEntries={['/login']}><AuthProvider><App /></AuthProvider></MemoryRouter>)
  await userEvent.selectOptions(await screen.findByLabelText('Language'), 'es')
  expect(localStorage.getItem('iamkit-locale')).toBe('es')
  expect(reload).toHaveBeenCalledOnce()
  await signIn()
  await waitFor(() => expect(preferences()).toEqual([{ locale: 'es' }]))
  await waitFor(() => expect(sessionStorage.getItem('iamkit-locale-picked')).toBeNull())
})

it('reads the saved preference when none was picked', async () => {
  render(<MemoryRouter initialEntries={['/login']}><AuthProvider><App /></AuthProvider></MemoryRouter>)
  await signIn()
  await waitFor(() => expect(preferences()).toEqual(['read']))
})
