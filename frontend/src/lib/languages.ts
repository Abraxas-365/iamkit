import type { Field, Option } from '@/components/library/patterns'
import { language, t } from '@/lib/i18n'

/** The languages IAMKit writes emails and texts in (internal/i18n/locales). */
export const languageCodes = ['ar', 'bg', 'cs', 'de', 'en', 'es', 'fr', 'hu', 'id', 'it', 'ja', 'ko', 'nl', 'pl', 'pt', 'pt-BR', 'ro', 'ru', 'sv', 'tr', 'uk', 'zh-CN', 'zh-TW']

/** languageName is a language tag's name in the console's language. */
export function languageName(code: string): string {
  try {
    const name = new Intl.DisplayNames([language()], { type: 'language' }).of(code) ?? code
    return name[0].toLocaleUpperCase(language()) + name.slice(1)
  } catch { return code }
}

/** languageOptions are the choices of a person's language: none, IAMKit's
 * own, and `current` when it is another one, so saving never changes it. */
export function languageOptions(current = ''): Option[] {
  const codes = current && !languageCodes.includes(current) ? [...languageCodes, current] : languageCodes
  const named = codes.map(value => ({ value, label: languageName(value) })).sort((a, b) => a.label.localeCompare(b.label, language()))
  return [{ value: '', label: t('Not set') }, ...named]
}

export const languageHint = {
  user: () => t('Emails and texts to this person are in this language when the environment offers it; otherwise in the environment’s. Applications read it as the locale claim.'),
  invitation: () => t('For the invitation email and the account it creates. Not set: the organization’s or the environment’s language.'),
}

/** languageField is a person's language in a FormDialog. */
export const languageField = (current = ''): Field => ({ name: 'locale', label: t('Language'), type: 'dropdown', optional: true, value: current, options: languageOptions(current), hint: languageHint.user() })
