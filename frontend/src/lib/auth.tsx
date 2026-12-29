import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { api, ApiError } from './api'
import { message } from './utils'
import { clearPicked, picked, remember, t } from '@/lib/i18n'
// syncLanguage applies the operator's saved console language
// (operators.locale), so the choice follows them to other browsers; the
// page reloads only when it differs from the language already loaded. A
// language chosen on the sign-in page becomes the saved one instead.
async function syncLanguage() {
  try {
    const chosen = picked()
    if (chosen !== undefined) {
      await api.put('/preferences', { locale: chosen })
      clearPicked()
      return
    }
    const { locale } = await api.get<{ locale: string | null }>('/preferences')
    // At most one reload per tab: a catalog that fails to load must not loop.
    if (remember(locale) && !sessionStorage.getItem('iamkit-locale-synced')) {
      sessionStorage.setItem('iamkit-locale-synced', '1')
      window.location.reload()
    }
  } catch { /* keep the browser's choice */ }
}
export interface Principal { operator_id: string; workspace_id: string; role: 'owner' | 'admin' | 'viewer'; method?: 'password' | 'sso' | 'key'; authenticated_at?: string }
export interface SSOProvider { id: string; name: string; type: 'oidc' | 'google' | 'microsoft' }
/** How operators sign in to this deployment (IAMKIT_OPERATOR_SSO_*, IAMKIT_OPERATOR_PASSWORD_LOGIN). */
export interface LoginOptions { password: boolean; password_mode?: 'enabled' | 'break_glass' | 'disabled'; providers: SSOProvider[] }
interface Auth { principal: Principal | null; options: LoginOptions | null; loading: boolean; error: string; reload: () => Promise<void>; login: (email: string, password: string, newPassword?: string) => Promise<void>; logout: () => Promise<void> }
const Context = createContext<Auth | null>(null)
// Deployments without the endpoint, or a failed request, keep the password form.
const passwordOnly: LoginOptions = { password: true, providers: [] }
async function loadOptions(): Promise<LoginOptions> {
  try {
    const response = await fetch('/management/v1/login-options', { credentials: 'same-origin', headers: { 'X-IAMKit-Console': '1' } })
    if (!response.ok) return passwordOnly
    const body = await response.json() as Partial<LoginOptions> | null
    const mode = body?.password_mode
    return { password: body?.password !== false, password_mode: mode === 'break_glass' || mode === 'disabled' ? mode : 'enabled', providers: Array.isArray(body?.providers) ? body.providers : [] }
  } catch { return passwordOnly }
}
export function AuthProvider({ children }: { children: ReactNode }) {
  const [principal, setPrincipal] = useState<Principal | null>(null)
  const [options, setOptions] = useState<LoginOptions | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const generation = useRef(0)
  const reload = useCallback(async () => {
    const current = ++generation.current
    setLoading(true); setError('')
    try { const p = await api.get<Principal>('/me'); if (current === generation.current) { setPrincipal(p); void syncLanguage() } }
    catch (e) { if (current === generation.current) { setPrincipal(null); if (!(e instanceof ApiError && e.status === 401)) setError(message(e)) } }
    finally { if (current === generation.current) setLoading(false) }
  }, [])
  useEffect(() => {
    let live = true
    const expired = () => { ++generation.current; setPrincipal(null); setLoading(false) }
    window.addEventListener('session-expired', expired)
    void reload()
    void loadOptions().then(o => { if (live) setOptions(o) })
    return () => { live = false; ++generation.current; window.removeEventListener('session-expired', expired) }
  }, [reload])
  async function login(email: string, password: string, newPassword?: string) {
    // new_password replaces a password that must change (PASSWORD_CHANGE_REQUIRED).
    await api.post<Principal>('/login', newPassword ? { email, password, new_password: newPassword } : { email, password })
    // Verify the browser accepted the Secure cookie, rather than trusting the login response.
    const p = await api.get<Principal>('/me')
    ++generation.current; setPrincipal(p); setError('')
    void syncLanguage()
  }
  async function logout() { await api.delete('/sessions/current'); ++generation.current; setPrincipal(null) }
  return <Context.Provider value={{ principal, options, loading, error, reload, login, logout }}>{children}</Context.Provider>
}
export function useAuth() { const value = useContext(Context); if (!value) throw new Error(t('AuthProvider required')); return value }
