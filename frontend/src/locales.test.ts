// @vitest-environment jsdom
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { apiMessage, loadLanguage, preferred, t } from '@/lib/i18n'
import { ApiError } from '@/lib/api'
import en from '@/locales/en.json'
import es from '@/locales/es.json'
import errors from '@/locales/errors.json'
import errorsEs from '@/locales/errors.es.json'

const catalogs: Record<string, Record<string, string>> = { es }
const errorCatalogs: Record<string, Record<string, string>> = { es: errorsEs }
const placeholders = (text: string) => [...text.matchAll(/\{\{\s*([\w.]+)\s*\}\}/g)].map(m => m[1]).sort()
// i18next plural forms beyond en's _one/_other (es adds _many).
const base = (key: string) => key.replace(/_(zero|two|few|many)$/, '_other')

describe('loadLanguage', () => {
  afterAll(() => loadLanguage('en'))
  it('translates and pluralizes in Spanish', async () => {
    await loadLanguage('es')
    expect(t('Save')).toBe('Guardar')
    expect(t('{{count}} attempts', { count: 1 })).toBe('1 intento')
    expect(t('{{count}} attempts', { count: 3 })).toBe('3 intentos')
    expect(t('{{count}} attempts', { count: 1_000_000 })).toBe('1000000 intentos')
    expect(document.documentElement.lang).toBe('es')
  })
})

describe('preferred', () => {
  afterEach(() => { vi.restoreAllMocks(); localStorage.clear(); document.head.innerHTML = '' })
  it('takes the stored choice, the browser, the deployment default, then English', () => {
    const languages = vi.spyOn(navigator, 'languages', 'get').mockReturnValue(['fr-FR'])
    expect(preferred()).toBe('en')
    document.head.innerHTML = '<meta name="iamkit-default-locale" content="es">'
    expect(preferred()).toBe('es')
    languages.mockReturnValue(['fr-FR', 'en-US'])
    expect(preferred()).toBe('en')
    localStorage.setItem('iamkit-locale', 'es')
    expect(preferred()).toBe('es')
  })
})

describe('apiMessage', () => {
  beforeAll(() => loadLanguage('es'))
  afterAll(() => loadLanguage('en'))
  it('translates messages, with the values the server filled in', () => {
    expect(apiMessage('role not found')).toBe('No se encontró el rol')
    expect(apiMessage('password must be 12-72 characters long')).toBe('La contraseña debe tener entre 12 y 72 caracteres')
    expect(apiMessage('display_name must be at most 80 characters')).toBe('display_name debe tener como máximo 80 caracteres')
    expect(apiMessage('locale must be one of en, es')).toBe('locale debe ser uno de en, es')
    // The translation may reorder them.
    expect(apiMessage('smtp_host is not used by provider webhook')).toBe('El proveedor webhook no usa smtp_host')
    expect(new ApiError(404, 'role not found').message).toBe('No se encontró el rol')
  })
  it('leaves what it does not know as the server wrote it', () => {
    for (const text of ['Ask the help desk for access', 'Your contract is required', 'toString', '']) expect(apiMessage(text)).toBe(text)
  })
  it('stays in English in the English console', async () => {
    await loadLanguage('en')
    expect(apiMessage('role not found')).toBe('role not found')
    await loadLanguage('es')
  })
  it('matches every message with values to its own translation', () => {
    const wrong = errors.filter(key => /\{\{\d+\}\}/.test(key)).filter(key => {
      const fill = (text: string) => text.replace(/\{\{(\d+)\}\}/g, (_, i) => `value${i}`)
      return apiMessage(fill(key)) !== fill(errorCatalogs.es[key])
    })
    expect(wrong).toEqual([])
  })
})

describe.each(Object.entries(errorCatalogs))('%s API errors', (_, catalog) => {
  it('translates every message of the API and no other', () => {
    expect(errors.filter(k => !(k in catalog))).toEqual([])
    expect(Object.keys(catalog).filter(k => !errors.includes(k))).toEqual([])
  })
  it('keeps the values of the English text', () => {
    expect(Object.entries(catalog).filter(([k, v]) => !v || placeholders(k).join() !== placeholders(v).join()).map(([k]) => k)).toEqual([])
  })
})

describe.each(Object.entries(catalogs))('%s catalog', (_, catalog) => {
  it('translates every console key', () => {
    expect(Object.keys(en).filter(k => !(k in catalog))).toEqual([])
  })

  it('has no keys the console no longer uses', () => {
    expect(Object.keys(catalog).filter(k => !(base(k) in en))).toEqual([])
  })

  it('keeps the placeholders of the English text', () => {
    const wrong = Object.entries(catalog).filter(([k, v]) => {
      const english = (en as Record<string, string>)[base(k)]
      return english !== undefined && placeholders(english).join() !== placeholders(v).join()
    })
    expect(wrong.map(([k]) => k)).toEqual([])
  })
})
