// @vitest-environment jsdom
import { readdirSync } from 'node:fs'
import { afterAll, expect, it } from 'vitest'
import { loadLanguage } from '@/lib/i18n'
import { languageCodes, languageName, languageOptions } from './languages'

afterAll(() => loadLanguage('en'))

it('lists the server’s languages', () => {
  const files = readdirSync('../internal/i18n/locales').filter(f => f.endsWith('.json')).map(f => f.replace('.json', ''))
  expect([...languageCodes].sort()).toEqual(files.sort())
})

it('names languages in the console’s language', async () => {
  expect(languageName('es')).toBe('Spanish')
  await loadLanguage('es')
  expect(languageName('es')).toBe('Español')
  expect(languageName('not a tag')).toBe('not a tag')
})

it('starts with no language and keeps a saved one IAMKit has no texts in', () => {
  expect(languageOptions()[0].value).toBe('')
  expect(languageOptions()).toHaveLength(languageCodes.length + 1)
  expect(languageOptions('es')).toHaveLength(languageCodes.length + 1)
  expect(languageOptions('es-PE').some(o => o.value === 'es-PE')).toBe(true)
})
