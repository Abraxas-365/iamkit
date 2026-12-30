import { useId, useRef, useState } from 'react'
import { TriangleAlert } from 'lucide-react'
import { message } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { TagInput } from '@/components/ui/tag-input'
import { ErrorState, RadioCards, selectClass, SwitchField } from '@/components/library/patterns'
import { attributeName, attributeProblem, KINDS, type Attribute, type Kind, type SelfAccess } from '@/lib/user-schema'
import { t } from '@/lib/i18n'

/** AttributeDialog adds or edits one attribute of the user schema. The name
 * of an existing attribute is fixed: profiles store values under it. */
export function AttributeDialog({ initial, taken, submit, onClose }: { initial: Attribute; taken: (name: string) => boolean; submit: (attribute: Attribute) => Promise<void>; onClose: () => void }) {
  const id = useId()
  const existing = initial.name !== ''
  const [draft, setDraft] = useState(initial)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const set = (change: Partial<Attribute>) => setDraft(previous => ({ ...previous, ...change }))
  return <Dialog open onOpenChange={open => { if (!open && !pending.current) onClose() }}><DialogContent className="sm:max-w-xl">
    <DialogTitle className="pr-6 text-base font-semibold">{existing ? t('Edit {{key}}', { key: initial.name }) : t('Add attribute')}</DialogTitle>
    <DialogDescription className="text-muted-foreground">{t('Existing profiles are not changed. One that does not match the new rules must match on its next change.')}</DialogDescription>
    <form className="space-y-4" onSubmit={async event => {
      event.preventDefault(); if (pending.current) return
      const attribute = { ...draft, name: draft.name.trim(), claim: draft.claim.trim(), maxLength: draft.maxLength.trim() }
      const problem = !existing && !attributeName.test(attribute.name) ? t('The name must start with a letter and use only letters, digits, ".", "_" or "-", up to 64 characters.') : attributeProblem(attribute, !existing && taken(attribute.name))
      if (problem) { setError(problem); return }
      pending.current = true; setBusy(true); setError('')
      try { await submit(attribute); onClose() } catch (e) { setError(message(e)) } finally { pending.current = false; setBusy(false) }
    }}>
      {!existing && <div className="space-y-1.5">
        <label className="text-sm font-medium" htmlFor={`${id}-name`}>{t('Name')}</label>
        <Input id={`${id}-name`} value={draft.name} required disabled={busy} autoComplete="off" spellCheck={false} aria-describedby={`${id}-name-hint`} onChange={e => set({ name: e.target.value })} />
        <p id={`${id}-name-hint`} className="text-xs text-muted-foreground">{t('The key in the profile, for example department. It cannot be renamed later.')}</p>
      </div>}
      <div className="space-y-1.5">
        <label className="text-sm font-medium" htmlFor={`${id}-kind`}>{t('Type')}</label>
        <select id={`${id}-kind`} className={selectClass} value={draft.kind} disabled={busy} onChange={e => set({ kind: e.target.value as Kind })}>
          {initial.kind === 'custom' && <option value="custom">{t('Custom rules (kept as they are)')}</option>}
          {KINDS.map(k => <option key={k.kind} value={k.kind}>{k.label}</option>)}
        </select>
        {draft.kind === 'custom' && <p className="text-xs text-muted-foreground">{t('This attribute has rules the form does not offer. Change them with Edit JSON.')}</p>}
      </div>
      {draft.kind === 'choice' && <div className="space-y-1.5">
        <label className="text-sm font-medium" htmlFor={`${id}-choices`}>{t('Allowed values')}</label>
        <TagInput id={`${id}-choices`} name="choices" defaultValue={draft.choices} disabled={busy} onChange={choices => set({ choices })} />
      </div>}
      {draft.kind === 'text' && <div className="space-y-1.5">
        <label className="text-sm font-medium" htmlFor={`${id}-max`}>{t('Maximum length')}<span className="ml-1 font-normal text-muted-foreground">{t('(optional)')}</span></label>
        <Input id={`${id}-max`} inputMode="numeric" value={draft.maxLength} disabled={busy} autoComplete="off" onChange={e => set({ maxLength: e.target.value })} />
      </div>}
      <RadioCards name="self" label={t('Who can use it')} value={draft.self} disabled={busy} onChange={self => set({ self: self as SelfAccess })} options={[
        { value: '', label: t('Operators only'), description: t('The user never sees it.') },
        { value: 'read', label: t('The user sees it'), description: draft.idp ? t('Operators and identity providers change it.') : t('Only operators change it.') },
        { value: 'write', label: t('The user edits it'), description: t('Also accepted at sign-up.') },
      ]} />
      <SwitchField label={t('Filled by identity providers')} checked={draft.idp} disabled={busy} onCheckedChange={idp => set({ idp })}
        hint={t('Organizations can map it to an attribute of their single sign-on or directory. Nothing is filled until a connection maps it.')} />
      <div role="status">{draft.idp && <p className="flex gap-2 rounded-lg border border-warning/30 bg-warning/5 p-3 text-sm text-warning"><TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0" />{t('Each organization\'s administrators then decide its value for their own users. Never use it to decide access to other organizations\' data.')}</p>}</div>
      <SwitchField label={t('Required')} checked={draft.required} disabled={busy} onCheckedChange={required => set({ required })}
        hint={draft.self === 'write' ? t('Accounts can still be created without a profile; your application is told what is missing so it can ask the user.') : t('Accounts can still be created without a profile; only an operator can fill this in.')} />
      <div className="space-y-1.5">
        <label className="text-sm font-medium" htmlFor={`${id}-claim`}>{t('Token claim')}<span className="ml-1 font-normal text-muted-foreground">{t('(optional)')}</span></label>
        <Input id={`${id}-claim`} value={draft.claim} disabled={busy} autoComplete="off" spellCheck={false} aria-describedby={`${id}-claim-hint`} onChange={e => set({ claim: e.target.value })} />
        <p id={`${id}-claim-hint`} className="text-xs text-muted-foreground">{t('Name under which applications receive the value in the ID token and UserInfo, with the profile scope. Empty: not released.')}</p>
      </div>
      <div role="status">{draft.self === 'write' && draft.claim.trim() && <p className="flex gap-2 rounded-lg border border-warning/30 bg-warning/5 p-3 text-sm text-warning"><TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0" />{t('Users choose this value themselves and applications receive it in the token. Never use it to decide permissions or access.')}</p>}</div>
      {error && <ErrorState error={error} />}
      <div className="flex justify-end gap-2 border-t pt-4"><Button type="button" variant="outline" disabled={busy} onClick={onClose}>{t('Cancel')}</Button><Button type="submit" disabled={busy}>{busy ? t('Saving…') : t('Save')}</Button></div>
    </form>
  </DialogContent></Dialog>
}
