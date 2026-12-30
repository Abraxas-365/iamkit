import { useEffect, useId, useRef, useState } from 'react'
import { toast } from 'sonner'
import { ApiError, api } from '@/lib/api'
import { message } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { DataTable, ErrorState } from '@/components/library/patterns'
import { idpAttributes, type ProfileAttribute } from '@/lib/user-schema'
import { t } from '@/lib/i18n'

/** ProfileMapping is the provider's attribute that fills each profile one. */
export type ProfileMapping = Record<string, string>

/** mapsProfile: GitHub and Apple send no attributes to map. */
export const mapsProfile = (provider: string) => !['github', 'github_enterprise', 'apple'].includes(provider)

const enterprise = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department'

/** sourceHint says how to name an attribute of the provider ('scim' for a
 * directory). */
export function sourceHint(provider: string): { hint: string; example: string } {
  switch (provider) {
    case 'scim': return { hint: t('SCIM attributes, such as title, name.givenName or the whole name of an extension attribute.'), example: enterprise }
    case 'saml': return { hint: t('Attribute names as they appear in the SAML assertion.'), example: 'department' }
    case 'ldap': return { hint: t('LDAP attribute names.'), example: 'departmentNumber' }
    case 'oauth2': return { hint: t('Members of the provider\'s user info, with dots for nested ones.'), example: 'data.department' }
    default: return { hint: t('Claims of the provider\'s ID token.'), example: 'department' }
  }
}

/** schemaAttributes reads the attributes identity providers may fill from the
 * environment's user schema; none without a schema. */
export const schemaAttributes = (environment: string) => (signal: AbortSignal) =>
  api.get<{ schema: Record<string, unknown> }>(`/environments/${environment}/user-schema`, signal).then(s => idpAttributes(s.schema)).catch(e => {
    if (e instanceof ApiError && e.status === 404) return []
    throw e
  })

/** ProfileMappingTable shows a connection's mapping. */
export function ProfileMappingTable({ mapping }: { mapping: ProfileMapping }) {
  return <DataTable columns={[t('Profile attribute'), t('Provider attribute')]} loading={false} error="" retry={() => {}}
    empty={<p className="text-sm text-muted-foreground">{t('No mappings: this connection does not change profiles.')}</p>}
    rows={Object.entries(mapping).sort(([a], [b]) => a.localeCompare(b)).map(([name, source]) => [<span className="font-mono text-xs">{name}</span>, <span className="break-all font-mono text-xs">{source}</span>])} />
}

/** ProfileMappingDialog edits which attributes of the provider fill the
 * profile. Only attributes the user schema marks are offered; mapped ones it
 * no longer marks are dropped on save, since they are not synced anyway. */
export function ProfileMappingDialog({ name, provider, mapping, attributes, emptyHint, save, onClose }: {
  name: string; provider: string; mapping: ProfileMapping
  attributes: (signal: AbortSignal) => Promise<ProfileAttribute[]>
  emptyHint: string; save: (mapping: ProfileMapping) => Promise<void>; onClose: () => void
}) {
  const id = useId()
  const [list, setList] = useState<ProfileAttribute[] | null>(null)
  const [draft, setDraft] = useState(mapping)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const load = useRef(attributes)
  useEffect(() => {
    const controller = new AbortController()
    load.current(controller.signal).then(setList).catch(e => { if (!controller.signal.aborted) setError(message(e)) })
    return () => controller.abort()
  }, [])
  const { hint, example } = sourceHint(provider)
  return <Dialog open onOpenChange={open => { if (!open && !pending.current) onClose() }}><DialogContent className="sm:max-w-xl">
    <DialogTitle className="pr-6 text-base font-semibold">{t('Profile attributes of {{name}}', { name })}</DialogTitle>
    <DialogDescription className="text-muted-foreground">{provider === 'scim'
      ? t('Filled when the directory creates or changes a user, for users whose home organization this is.')
      : t('Filled at every sign-in, for users whose home organization this is.')}</DialogDescription>
    <form className="space-y-4" onSubmit={async event => {
      event.preventDefault(); if (pending.current || !list) return
      const next = Object.fromEntries(list.map(a => [a.name, (draft[a.name] ?? '').trim()]).filter(([, source]) => source))
      pending.current = true; setBusy(true); setError('')
      try { await save(next); toast.success(t('Mapping saved')); onClose() } catch (e) { setError(message(e)) } finally { pending.current = false; setBusy(false) }
    }}>
      {!list && !error && <p role="status" className="text-sm text-muted-foreground">{t('Loading…')}</p>}
      {list?.length === 0 && <p className="text-sm text-muted-foreground">{emptyHint}</p>}
      {!!list?.length && <>
        <p id={`${id}-hint`} className="text-xs text-muted-foreground">{hint} {t('Leave one empty to stop filling it; what is already stored stays.')} {t('A value the provider stops sending is cleared.')}</p>
        {list.map(a => <div key={a.name} className="space-y-1.5">
          <label className="text-sm font-medium" htmlFor={`${id}-${a.name}`}>{a.title || a.name}{a.title && <span className="ml-2 font-mono text-xs font-normal text-muted-foreground">{a.name}</span>}</label>
          <Input id={`${id}-${a.name}`} value={draft[a.name] ?? ''} placeholder={t('For example {{example}}', { example })} disabled={busy} autoComplete="off" spellCheck={false} aria-describedby={`${id}-hint`} onChange={e => setDraft({ ...draft, [a.name]: e.target.value })} />
          {a.description && <p className="text-xs text-muted-foreground">{a.description}</p>}
        </div>)}
      </>}
      {error && <ErrorState error={error} />}
      <div className="flex justify-end gap-2 border-t pt-4"><Button type="button" variant="outline" disabled={busy} onClick={onClose}>{t('Cancel')}</Button>{!!list?.length && <Button type="submit" disabled={busy}>{busy ? t('Saving…') : t('Save')}</Button>}</div>
    </form>
  </DialogContent></Dialog>
}
