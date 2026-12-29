// Console i18n. Keys are the English text (`t('Create project')`); the
// catalogs in src/locales map them to a language, and a missing entry shows
// the English key. Plural keys add i18next suffixes (`_one`, `_other`, …)
// in every catalog, including en.json. `npm run i18n` regenerates en.json
// from the sources; src/locales.test.ts keeps the catalogs complete.
//
// The language is chosen once, before the app is imported (main.tsx awaits
// loadLanguage), so module-level t() calls see it; changing it reloads the
// page. Order: the operator's saved preference (operators.locale, mirrored
// in localStorage), else the browser's languages, else the deployment's
// default (IAMKIT_DEFAULT_LOCALE, a meta tag of index.html), else English.
//
// The API answers errors in English. errors.json lists its messages
// (generated: make api-errors) and errors.<language>.json translates them,
// see apiMessage.
import i18next from 'i18next'
import { createElement, Fragment, type ReactNode } from 'react'
import en from '@/locales/en.json'

/** Languages the console is translated into. */
export const LANGUAGES = [
  { code: 'en', name: 'English' },
  { code: 'es', name: 'Español' },
] as const
export type Language = (typeof LANGUAGES)[number]['code']
const STORAGE = 'iamkit-locale'
const catalogs: Record<Language, () => Promise<{ default: Record<string, string> }>> = {
  en: async () => ({ default: en }),
  es: () => import('@/locales/es.json'),
}
const errorCatalogs: Record<Exclude<Language, 'en'>, () => Promise<{ default: Record<string, string> }>> = {
  es: () => import('@/locales/errors.es.json'),
}

const i18n = i18next.createInstance()
void i18n.init({
  lng: 'en', fallbackLng: 'en', initAsync: false, resources: { en: { translation: en } },
  // English text is the key: no nesting or namespaces, and React escapes.
  keySeparator: false, nsSeparator: false, returnEmptyString: false, interpolation: { escapeValue: false },
})

/** Translates English text; `{{name}}` placeholders take values, `count` picks the plural. */
export function t(key: string, values?: Record<string, unknown>): string {
  return values ? i18n.t(key, values) : i18n.t(key)
}

/** rich translates a sentence whose placeholders are elements
 * (`rich('Set {{name}} on the server.', { name: <code>X</code> })`), so
 * translators can move them; a numeric `count` picks the plural. */
export function rich(key: string, values: Record<string, ReactNode>): ReactNode {
  const template = i18n.t(key, { skipInterpolation: true, ...(typeof values.count === 'number' && { count: values.count }) })
  const parts = template.split(/\{\{\s*([\w.]+)\s*\}\}/)
  return createElement(Fragment, null, ...parts.map((part, i) => i % 2 ? values[part] ?? null : part))
}

/** The language in use, also for Intl formatting. */
export function language(): Language { return i18n.language as Language }

/** match picks the console language for a BCP 47 tag ('es-MX' → 'es'). */
export function match(tag: string | null | undefined): Language | undefined {
  const base = tag?.toLowerCase().split('-')[0]
  return LANGUAGES.find(l => l.code === base)?.code
}

/** The deployment's default language (IAMKIT_DEFAULT_LOCALE), when the console has it. */
function deployment(): Language | undefined {
  return match(document.querySelector<HTMLMetaElement>('meta[name="iamkit-default-locale"]')?.content)
}

/** The stored choice, else the browser's first supported language, else the deployment's default, else English. */
export function preferred(): Language {
  return saved() ?? navigator.languages?.map(match).find(Boolean) ?? deployment() ?? 'en'
}

/** Loads a language's catalogs and switches to it. */
export async function loadLanguage(code: Language = preferred()): Promise<void> {
  if (code === 'en') setErrors({})
  else {
    const [texts, errors] = await Promise.all([catalogs[code](), errorCatalogs[code]()])
    if (!i18n.hasResourceBundle(code, 'translation')) i18n.addResourceBundle(code, 'translation', texts.default)
    setErrors(errors.default)
  }
  await i18n.changeLanguage(code)
  document.documentElement.lang = code
}

let errors: Record<string, string> = {}
let templates: { pattern: RegExp; text: string }[] = []

/** setErrors indexes the messages with runtime values ({{0}}) as patterns,
 * the most specific (most fixed text) first. A leading value is a field name:
 * one word, so that a sentence the catalog lacks is not half translated. */
function setErrors(catalog: Record<string, string>) {
  errors = catalog
  const fixed = (key: string) => key.replace(/\{\{\d+\}\}/g, '').length
  templates = Object.entries(catalog).filter(([key]) => /\{\{\d+\}\}/.test(key))
    .sort(([a], [b]) => fixed(b) - fixed(a))
    .map(([key, text]) => {
      const source = key.split(/\{\{\d+\}\}/).map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
      return { pattern: new RegExp(`^${source.reduce((all, part, i) => all + (i === 1 && !source[0] ? '(\\S+)' : '(.+?)') + part)}$`, 's'), text }
    })
}

/** apiMessage translates an API error message; one the catalog lacks (an
 * action's own message, a provider's answer) stays as the server wrote it. */
export function apiMessage(message: string): string {
  if (Object.hasOwn(errors, message)) return errors[message]
  for (const { pattern, text } of templates) {
    const values = pattern.exec(message)
    if (values) return text.replace(/\{\{(\d+)\}\}/g, (_, i) => values[Number(i) + 1])
  }
  return message
}

/** Remembers a language in this browser (null: follow the browser); returns whether it differs from the current one. */
export function remember(code: string | null | undefined): boolean {
  const lang = match(code)
  try { if (lang) localStorage.setItem(STORAGE, lang); else localStorage.removeItem(STORAGE) } catch { /* storage blocked */ }
  return (lang ?? preferred()) !== language()
}

const PICKED = 'iamkit-locale-picked'

/** Remembers a language chosen without a session, and that it was just
 * chosen in this tab (see picked); returns whether it differs. */
export function pick(code: Language | string | null): boolean {
  try { sessionStorage.setItem(PICKED, code ?? '') } catch { /* storage blocked */ }
  return remember(code)
}

/** The language chosen before signing in: null follows the browser, undefined when none was chosen. */
export function picked(): Language | null | undefined {
  try {
    const code = sessionStorage.getItem(PICKED)
    return code === null ? undefined : match(code) ?? null
  } catch { return undefined }
}

/** Forgets the choice once it is saved as the operator's preference. */
export function clearPicked() {
  try { sessionStorage.removeItem(PICKED) } catch { /* storage blocked */ }
}

/** The language saved in this browser, if any. */
export function saved(): Language | undefined {
  try { return match(localStorage.getItem(STORAGE)) } catch { return undefined }
}

/** Formats a date and time in the console language. */
export function formatDateTime(value: string | number | Date, options: Intl.DateTimeFormatOptions = { dateStyle: 'medium', timeStyle: 'short' }): string {
  return new Date(value).toLocaleString(language(), options)
}

/** Formats a number in the console language. */
export function formatNumber(value: number, options?: Intl.NumberFormatOptions): string {
  return new Intl.NumberFormat(language(), options).format(value)
}
