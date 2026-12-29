import { useState } from 'react'
import { Languages } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { LANGUAGES, pick, remember, saved, t } from '@/lib/i18n'
import { cn, message } from '@/lib/utils'

function LanguageSelect({ label, value, disabled, onChange, className }: { label: string; value: string; disabled?: boolean; onChange: (code: string) => void; className?: string }) {
  return <label className={cn('flex items-center gap-2 text-xs text-muted-foreground', className)}>
    <Languages className="size-3.5 shrink-0" aria-hidden />
    <select aria-label={label} className="h-7 min-w-0 flex-1 rounded-md border border-input bg-background px-2 text-xs" value={value} disabled={disabled} onChange={e => onChange(e.target.value)}>
      <option value="">{t('Browser language')}</option>
      {LANGUAGES.map(l => <option key={l.code} value={l.code} lang={l.code}>{l.name}</option>)}
    </select>
  </label>
}

/** The operator's console language (operators.locale); empty follows the
 * browser. A change is saved, then the page reloads in that language. */
export function LanguageMenu() {
  const [value, setValue] = useState<string>(saved() ?? '')
  const [busy, setBusy] = useState(false)
  async function choose(next: string) {
    setBusy(true)
    try {
      await api.put('/preferences', { locale: next || null })
      setValue(next)
      if (remember(next || null)) window.location.reload()
    } catch (e) { toast.error(message(e)) } finally { setBusy(false) }
  }
  return <LanguageSelect className="px-2" label={t('Console language')} value={value} disabled={busy} onChange={next => void choose(next)} />
}

/** The language of pages without an operator session: sign-in, account setup
 * and the organization portal. This browser remembers it; an operator who
 * then signs in keeps it as their preference (auth.tsx). */
export function LanguagePicker({ className }: { className?: string }) {
  const [value, setValue] = useState<string>(saved() ?? '')
  return <LanguageSelect className={className} label={t('Language')} value={value} onChange={next => { setValue(next); if (pick(next || null)) window.location.reload() }} />
}
