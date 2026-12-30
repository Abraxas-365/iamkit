import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, Pencil, Plus, RotateCcw, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { usePaginatedList } from '@/hooks/use-paginated-list'
import { message } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { PaginationBar } from '@/components/ui/pagination-bar'
import { SearchSelect, type SearchItem } from '@/components/ui/search-select'
import { ConfirmDialog, DataTable, FormDialog, ID, PageHeader, Status, type Field } from '@/components/library/patterns'
import { Dialog, DialogContent, DialogTitle, DialogDescription } from '@/components/ui/dialog'
import { providerLabel, oauth2Options, samlOptions, ldapOptions, oidcGroupProviders, mappingRows, GroupMappingEditor, groupSource, loginClientOption, loginClientSource, type GroupMappingRow } from './federation-connection-form'
import { mapsProfile, ProfileMappingDialog, ProfileMappingTable, schemaAttributes, type ProfileMapping } from '@/components/library/profile-mapping'
import { formatDateTime, t } from '@/lib/i18n'

export interface ConnectionDetail {
  id: string; organization_id: string | null; organization_name?: string; name: string; issuer: string; client_id: string
  provider?: string; options?: {
    tenant?: string; tenants?: string[]; domains?: string[]; team_id?: string; key_id?: string; base_url?: string; prompt?: string
    authorize_url?: string; token_url?: string; userinfo_url?: string; scopes?: string[]
    groups_claim?: string
    claims?: { subject?: string; email?: string; email_verified?: string; name?: string; groups?: string }
    metadata_url?: string; metadata_xml?: string; name_id_format?: string; sign_requests?: boolean; single_logout?: boolean; idp_initiated_client_id?: string
    attributes?: { subject?: string; email?: string; name?: string; groups?: string }
    url?: string; start_tls?: boolean; bind_dn?: string; user_base_dn?: string; user_filter?: string; ca_pem?: string
  }
  saml?: { entity_id: string; acs_url: string; metadata_url: string }
  secret_env: string; secret_source: 'env' | 'sealed' | 'none'; active: boolean; linked: number
  jit_provisioning: boolean; jit_group_id: string | null; enforcement: 'optional' | 'enforced'
  signup?: boolean; link_email?: boolean; signup_organization_id?: string | null; signup_group_id?: string | null
  update_profile?: boolean; callback_url?: string; created_at: string
  group_mappings?: GroupMappingRow[]
  profile_mapping?: ProfileMapping
}
interface ExternalIdentity {
  connection_id: string; subject: string
  user_id: string; user_name: string; user_email: string
  origin: 'linked' | 'jit' | 'email' | 'signup'; created_at: string
}

const origins: Record<string, string> = { jit: 'Just-in-time', email: t('Verified email'), signup: 'Sign-up', linked: t('Linked') }
const tenants: Record<string, string> = { common: t('Work, school and personal accounts'), organizations: t('Work and school accounts'), consumers: t('Personal accounts') }

// prompts are the choices of options.prompt ('auto' = none sent).
export const prompts = () => [
  { label: t('Sign in with the current account'), value: 'auto' },
  { label: t('Always choose the account'), value: 'select_account' },
  { label: t('Always ask for the password'), value: 'login' },
]

const named = (item: Record<string, unknown>) => ({ id: String(item.id), label: String(item.name || item.email || item.id), inactive: item.active === false })

export default function FederationDetailPage() {
  const { project, environment, connectionId } = useParams()
  const base = `/environments/${environment}`
  const backPath = `/projects/${project}/environments/${environment}/federation`

  const { principal } = useAuth()
  const canWrite = principal?.role !== 'viewer'

  const [conn, setConn] = useState<ConnectionDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const identities = usePaginatedList<ExternalIdentity>(`${base}/federation-connections/${connectionId}/identities`)

  const [linking, setLinking] = useState(false)
  const [unlinking, setUnlinking] = useState<ExternalIdentity | null>(null)
  const [editing, setEditing] = useState(false)
  const [version, setVersion] = useState(0)
  const [enabling, setEnabling] = useState(false)
  const [mapping, setMapping] = useState(false)
  const [profiling, setProfiling] = useState(false)

  useEffect(() => {
    if (!environment || !connectionId) return
    setLoading(true)
    api.get<ConnectionDetail>(`${base}/federation-connections/${connectionId}`)
      .then(data => { setConn(data); setLoading(false); setError('') })
      .catch(e => { setError(message(e)); setLoading(false) })
  }, [environment, connectionId, base, version])

  // The client is stored by ID; people read its name.
  const loginClientId = conn?.options?.idp_initiated_client_id
  const [loginClient, setLoginClient] = useState('')
  useEffect(() => {
    setLoginClient('')
    if (!loginClientId) return
    const controller = new AbortController()
    api.get<SearchItem>(`${base}/oauth-clients/${loginClientId}`, controller.signal)
      .then(c => setLoginClient(loginClientOption(c).label))
      .catch(() => { if (!controller.signal.aborted) setLoginClient(t('Unavailable')) })
    return () => controller.abort()
  }, [base, loginClientId])

  if (loading) return <div className="space-y-6">
    <Link to={backPath} className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground transition-colors">
      <ArrowLeft className="size-3.5" />{t('Back to sign-in providers')}
    </Link>
    <p className="text-sm text-muted-foreground">{t('Loading connection…')}</p>
  </div>

  if (error || !conn) return <div className="space-y-6">
    <Link to={backPath} className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground transition-colors">
      <ArrowLeft className="size-3.5" />{t('Back to sign-in providers')}
    </Link>
    <p className="text-sm text-destructive">{error || t('Connection not found')}</p>
  </div>

  return <div className="space-y-8">
    <div className="space-y-3">
      <Link to={backPath} className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground transition-colors">
        <ArrowLeft className="size-3.5" />{t('Back to sign-in providers')}
      </Link>
      <PageHeader title={conn.name} description={conn.id} actions={<div className="flex items-center gap-2">
        <Status active={conn.active} />
        {canWrite && conn.active && <Button variant="outline" onClick={() => setEditing(true)}><Pencil className="size-4" /> {t('Edit')}</Button>}
        {canWrite && !conn.active && <Button variant="outline" disabled={enabling} onClick={async () => {
          setEnabling(true)
          try {
            await api.post(`${base}/federation-connections/${conn.id}/enable`)
            toast.success(t('{{name}} enabled', { name: conn.name }))
            setVersion(v => v + 1)
          } catch (e) { toast.error(message(e)) } finally { setEnabling(false) }
        }}><RotateCcw className="size-4" /> {t('Enable')}</Button>}
      </div>} />
    </div>

    {/* Connection info */}
    <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
      <InfoCard label={t('Provider')} value={providerLabel(conn.provider ?? 'oidc')} />
      <InfoCard label={t('Scope')} value={conn.organization_id ? t('Organization {{name}}', { name: conn.organization_name || t('Unavailable') }) : t('Environment-wide')} />
      <InfoCard label={conn.saml ? t('IdP entity ID') : conn.provider === 'ldap' ? t('Directory') : t('Issuer')} value={conn.issuer + (conn.options?.start_tls ? ' (StartTLS)' : '')} mono />
      {conn.provider === 'ldap' ? <>
        <InfoCard label={t('User base DN')} value={conn.options?.user_base_dn ?? ''} mono />
        <InfoCard label={t('User filter')} value={conn.options?.user_filter || '(|(mail={email})(userPrincipalName={email}))'} mono />
        <InfoCard label={t('Service account')} value={conn.options?.bind_dn || t('Anonymous search')} mono={!!conn.options?.bind_dn} />
        <InfoCard label={t('Certificate trust')} value={conn.options?.ca_pem ? t('Custom CA certificate') : t('System roots')} />
        {conn.options?.attributes && <InfoCard label={t('Attributes')} value={Object.entries(conn.options.attributes).map(([k, name]) => `${k} ← ${name}`).join(', ')} mono />}
      </> : conn.saml ? <>
        <InfoCard label={t('SP entity ID (audience)')} value={conn.saml.entity_id} mono />
        <InfoCard label={t('ACS URL (HTTP-POST)')} value={conn.saml.acs_url} mono />
        <InfoCard label={t('SP metadata URL')} value={conn.saml.metadata_url} mono />
        <InfoCard label={t('IdP metadata')} value={conn.options?.metadata_url || t('Pasted XML')} mono={!!conn.options?.metadata_url} />
        <InfoCard label={t('NameID / attributes')} value={`${conn.options?.name_id_format || t('unspecified')}` + (conn.options?.attributes ? ' · ' + Object.entries(conn.options.attributes).map(([k, name]) => `${k} ← ${name}`).join(', ') : '') + (conn.options?.sign_requests ? t(' · signed requests') : '') + (conn.options?.single_logout ? t(' · single logout') : '')} mono />
        <InfoCard label={t('IdP-initiated client')} value={!conn.options?.idp_initiated_client_id ? t('None (IdP-initiated sign-in refused)') : loginClient || t('Loading…')} />
      </> : <InfoCard label={conn.provider === 'apple' ? t('Services ID') : t('Client ID')} value={conn.client_id} mono />}
      {conn.provider === 'microsoft' && conn.options?.tenant && <InfoCard label={t('Accounts')} value={(tenants[conn.options.tenant] ?? t('Tenant {{tenant}}', { tenant: conn.options.tenant })) + (conn.options.tenants?.length ? ' · ' + t('only {{count}} allowed tenants', { count: conn.options.tenants.length }) : '')} />}
      {conn.provider === 'apple' && <InfoCard label={t('Apple team / key')} value={`${conn.options?.team_id ?? ''} / ${conn.options?.key_id ?? ''}`} mono />}
      {conn.provider === 'google' && <InfoCard label={t('Accounts')} value={conn.options?.domains?.length ? t('Google Workspace: {{domains}}', { domains: conn.options.domains.join(', ') }) : t('Any Google account')} />}
      {conn.options?.base_url && <InfoCard label={conn.provider === 'gitlab' ? t('GitLab URL') : t('Server URL')} value={conn.options.base_url} mono />}
      {conn.provider === 'oauth2' && <>
        <InfoCard label={t('Endpoints')} value={`${conn.options?.authorize_url ?? ''} · ${conn.options?.token_url ?? ''} · ${conn.options?.userinfo_url ?? ''}`} mono />
        <InfoCard label={t('Claim mapping')} value={Object.entries(conn.options?.claims ?? {}).map(([k, path]) => `${k} ← ${path}`).join(', ') + (conn.options?.claims?.email_verified ? '' : t(' (email never verified)'))} mono />
      </>}
      <InfoCard label={t('Profile sync')} value={conn.update_profile ? t('On: name and passwordless emails follow the provider at every sign-in') : t('Off')} />
      {!conn.organization_id && <>
        <InfoCard label={t('Sign-up')} value={conn.signup ? (conn.signup_group_id ? t('On, joins organization {{organization}} and group {{group}}', { organization: conn.signup_organization_id, group: conn.signup_group_id }) : t('On, joins organization {{organization}}', { organization: conn.signup_organization_id })) : t('Off: only existing or linked users')} />
        <InfoCard label={t('Email linking')} value={conn.link_email ? t('On: verified email signs in to the matching account') : t('Off')} />
      </>}
      {conn.callback_url && !conn.saml && <InfoCard label={t('Redirect URI')} value={conn.callback_url} mono />}
      {conn.secret_source !== 'none' && <InfoCard label={conn.provider === 'ldap' ? t('Service account password') : t('Client secret')} value={conn.secret_source === 'sealed' ? t('Stored encrypted') : t('Env variable {{name}}', { name: conn.secret_env })} mono={conn.secret_source !== 'sealed'} />}
      {conn.organization_id && <>
        <InfoCard label={t('Just-in-time provisioning')} value={conn.jit_provisioning ? (conn.jit_group_id ? t('On, joins group {{group}}', { group: conn.jit_group_id }) : t('On, no default group')) : t('Off')} />
        <InfoCard label={t('Enforcement')} value={conn.enforcement === 'enforced' ? t('Enforced: password login blocked for verified domains') : t('Optional')} />
        <InfoCard label={t('Email linking')} value={conn.link_email ? t("On: members on the organization's verified domains are linked by email") : t('Off')} />
      </>}
    </div>

    {conn.organization_id && <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="font-mono text-lg font-semibold">{t('Group mapping')}</h2>
          <p className="text-sm text-muted-foreground">{t('Members join or leave these groups at every sign-in, from the groups the identity provider sends. Other groups are never touched.')}</p>
        </div>
        {canWrite && conn.active && <Button variant="outline" onClick={() => setMapping(true)}><Pencil className="size-4" /> {t('Edit mapping')}</Button>}
      </div>
      <DataTable columns={[t('Provider value'), t('Group')]} loading={false} error="" retry={() => {}}
        empty={<p className="text-sm text-muted-foreground">{t('No mappings: sign-ins do not change group membership.')}</p>}
        rows={(conn.group_mappings ?? []).map(m => [<span className="break-all font-mono text-xs">{m.value}</span>, <ID value={m.group_id} />])} />
    </div>}

    {conn.organization_id && mapsProfile(conn.provider ?? 'oidc') && <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="font-mono text-lg font-semibold">{t('Profile attributes')}</h2>
          <p className="text-sm text-muted-foreground">{t('Filled from the identity provider at every sign-in, for users whose home organization this is.')}</p>
        </div>
        {canWrite && conn.active && <Button variant="outline" onClick={() => setProfiling(true)}><Pencil className="size-4" /> {t('Map profile attributes')}</Button>}
      </div>
      <ProfileMappingTable mapping={conn.profile_mapping ?? {}} />
    </div>}

    {/* Linked identities */}
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="font-mono text-lg font-semibold">{t('Linked identities')}</h2>
          <p className="text-sm text-muted-foreground">{t('Users authenticated through this provider.')}</p>
        </div>
        {canWrite && <Button variant="outline" onClick={() => setLinking(true)}><Plus className="size-4" /> {t('Link identity')}</Button>}
      </div>

      <PaginationBar state={identities} noun="identities" />

      <DataTable
        columns={[t('User'), t('Subject'), t('Origin'), ...(canWrite ? [t('Actions')] : [])]}
        loading={identities.loading}
        error={identities.error}
        retry={identities.reload}
        rows={identities.data.map(id => {
          const cells: React.ReactNode[] = [
            <div className="space-y-1">
              <p className="font-medium">{id.user_name}</p>
              <p className="text-xs text-muted-foreground">{id.user_email}</p>
              <ID value={id.user_id} />
            </div>,
            <span className="break-all font-mono text-xs">{id.subject}</span>,
            <span className="text-xs text-muted-foreground" title={id.created_at ? formatDateTime(id.created_at) : undefined}>{origins[id.origin] ?? t('Linked')}</span>,
          ]
          if (canWrite) cells.push(
            <Button variant="ghost" size="icon" aria-label={t('Unlink {{value}}', { value: id.user_name || id.user_id })} onClick={() => setUnlinking(id)}>
              <Trash2 className="size-4" />
            </Button>,
          )
          return cells
        })}
      />
    </div>

    {/* Link identity dialog */}
    {linking && <LinkIdentityDialog
      base={base}
      connectionId={connectionId!}
      onClose={() => setLinking(false)}
      onLinked={() => { identities.reload(); setLinking(false); setConn(c => c ? { ...c, linked: c.linked + 1 } : c) }}
    />}

    {editing && <FormDialog
      title={t('Edit connection')}
      description={conn.organization_id ? t('Leave the secret empty to keep the current one. Enforcement requires a verified domain.') : t('Leave the secret empty to keep the current one. Sign-up needs an organization for new users.')}
      fields={editFields(conn, base)}
      onClose={() => setEditing(false)}
      submit={async values => {
        await api.patch(`${base}/federation-connections/${connectionId}`, connectionPatch(conn, values))
        setVersion(v => v + 1)
      }}
    />}

    {mapping && conn.organization_id && <GroupMappingDialog base={base} conn={conn} onClose={() => setMapping(false)} onSaved={() => { setMapping(false); setVersion(v => v + 1) }} />}

    {profiling && <ProfileMappingDialog name={conn.name} provider={conn.provider ?? 'oidc'} mapping={conn.profile_mapping ?? {}} attributes={schemaAttributes(environment!)} emptyHint={t('No attribute of the user schema is filled by identity providers. Turn that on for the ones you want in User schema.')} onClose={() => setProfiling(false)}
      save={async profile_mapping => { await api.patch(`${base}/federation-connections/${conn.id}`, { profile_mapping }); setVersion(v => v + 1) }} />}

    {/* Unlink confirm */}
    {unlinking && (
      <ConfirmDialog
        title={t('Unlink {{user}}?', { user: unlinking.user_name || t('this user') })}
        description={t('{{value}} can no longer sign in through this connection. Their user account and other sign-in methods are kept.', { value: unlinking.user_name || unlinking.user_id })}
        confirmLabel={t('Unlink')}
        onClose={() => setUnlinking(null)}
        confirm={async () => {
          await api.delete(`${base}/external-identities/${connectionId}/${unlinking.user_id}`)
          toast.success(t('Identity unlinked'))
          identities.reload()
          setConn(c => c ? { ...c, linked: Math.max(0, c.linked - 1) } : c)
        }}
      />
    )}
  </div>
}

export function editFields(conn: ConnectionDetail, base: string): Field[] {
  const apple = conn.provider === 'apple'
  const fields: Field[] = [{ name: 'name', label: t('Name'), value: conn.name }]
  if (conn.provider === 'saml') {
    const o = conn.options ?? {}
    fields.push(
      { name: 'metadata_url', label: t('IdP metadata URL'), optional: true, value: o.metadata_url ?? '', hint: t('Saving refetches it (a new signing certificate, for instance). Empty keeps the pasted XML unless you paste new XML below.') },
      { name: 'metadata_xml', label: t('New IdP metadata XML'), optional: true, value: '', hint: t('Replaces the metadata; the IdP entity ID must stay the same.') },
      { name: 'name_id_format', label: t('NameID format'), type: 'dropdown', value: o.name_id_format || 'unspecified', options: [{ label: t('Unspecified'), value: 'unspecified' }, { label: t('Persistent'), value: 'persistent' }, { label: t('Email address'), value: 'email' }, { label: t('Transient'), value: 'transient' }] },
      { name: 'attr_subject', label: t('User ID attribute'), optional: true, value: o.attributes?.subject ?? '', hint: t('Required with transient NameIDs.') },
      { name: 'attr_email', label: t('Email attribute'), optional: true, value: o.attributes?.email ?? '' },
      { name: 'attr_name', label: t('Name attribute'), optional: true, value: o.attributes?.name ?? '' },
      { name: 'attr_groups', label: t('Groups attribute'), optional: true, value: o.attributes?.groups ?? '', hint: t('Multi-valued attribute with the user\'s groups. Empty tries groups, memberOf and the Microsoft groups claim.') },
      { name: 'sign_requests', label: t('Sign authentication requests'), type: 'checkbox', value: !!o.sign_requests },
      { name: 'single_logout', label: t('Single logout'), type: 'checkbox', value: !!o.single_logout },
      { name: 'idp_initiated_client_id', label: t('IdP-initiated sign-in client'), type: 'select', optional: true, value: o.idp_initiated_client_id ?? '', source: { ...loginClientSource(base, conn.organization_id ?? ''), placeholder: t('Search applications…') }, hint: t('An OAuth client with an initiate login URI. Empty refuses IdP-initiated responses.') },
    )
  } else if (conn.provider === 'ldap') {
    const o = conn.options ?? {}
    fields.push(
      { name: 'ldap_url', label: t('Server URL'), value: o.url ?? conn.issuer, hint: t('Same host and port; ldaps:// or ldap:// with StartTLS.') },
      { name: 'start_tls', label: t('Use StartTLS (ldap:// only)'), type: 'checkbox', value: !!o.start_tls },
      { name: 'user_base_dn', label: t('User base DN'), value: o.user_base_dn ?? '', hint: t('Cannot change: create another connection for another subtree.') },
      { name: 'user_filter', label: t('User filter'), optional: true, value: o.user_filter ?? '', hint: t('With {email} or {username}; empty uses (|(mail={email})(userPrincipalName={email})).') },
      { name: 'bind_dn', label: t('Service account DN'), optional: true, value: o.bind_dn ?? '', hint: t('Empty searches anonymously.') },
      { name: 'client_secret', label: conn.secret_source === 'sealed' ? t('New service account password') : t('Service account password'), type: 'password', optional: true, hint: t('Stored encrypted. Needed when you set a service account DN for the first time.') },
      { name: 'ca_pem', label: t('CA certificate (PEM)'), optional: true, value: o.ca_pem ?? '', hint: t('Empty trusts the system roots.') },
      { name: 'attr_subject', label: t('User ID attribute'), optional: true, value: o.attributes?.subject ?? '', hint: t('Empty: objectGUID, entryUUID, else the DN.') },
      { name: 'attr_email', label: t('Email attribute'), optional: true, value: o.attributes?.email ?? '' },
      { name: 'attr_name', label: t('Name attribute'), optional: true, value: o.attributes?.name ?? '' },
      { name: 'attr_groups', label: t('Groups attribute'), optional: true, value: o.attributes?.groups ?? '', hint: t('Empty: memberOf.') },
    )
  } else fields.push(
    { name: 'client_secret', label: apple ? t('New private key (.p8)') : conn.secret_source === 'sealed' ? t('New client secret') : t('Client secret (replaces env variable)'), type: 'password', optional: true, hint: apple ? t('Paste the whole key, including the BEGIN and END lines. Stored encrypted.') : t('Stored encrypted.') },
  )
  if (apple) fields.push({ name: 'key_id', label: t('Key ID'), value: conn.options?.key_id ?? '', hint: t('Change it together with the new private key.') })
  if (conn.provider === 'microsoft' && (conn.options?.tenant === 'common' || conn.options?.tenant === 'organizations')) {
    fields.push({ name: 'tenants', label: t('Allowed tenants'), type: 'tags', optional: true, tags: conn.options?.tenants ?? [], hint: t('Only these tenant IDs may sign in; empty accepts any tenant.') })
  }
  if (conn.provider === 'google') {
    fields.push({ name: 'domains', label: t('Workspace domains'), type: 'tags', optional: true, tags: conn.options?.domains ?? [], hint: conn.organization_id ? t('Only Google accounts of these Workspace domains can sign in. Keep the organization\'s domains here.') : t('Only Google Workspace accounts of these domains can sign in; empty accepts any Google account.') })
  }
  if (conn.provider === 'microsoft' || conn.provider === 'google' || conn.provider === 'oidc') {
    fields.push({ name: 'prompt', label: t('Account choice'), type: 'dropdown', value: conn.options?.prompt || 'auto', options: prompts(), hint: t('What the provider shows at sign-in when the browser is already signed in to it.') })
  }
  if (conn.organization_id && oidcGroupProviders.includes((conn.provider ?? 'oidc') as never)) {
    fields.push({ name: 'groups_claim', label: t('Groups claim'), optional: true, value: conn.options?.groups_claim ?? '', hint: t('ID token claim with the user\'s groups (an array or a string). Empty uses "groups".') })
  }
  if (conn.provider === 'oauth2') {
    const o = conn.options ?? {}
    fields.push(
      { name: 'authorize_url', label: t('Authorization URL'), value: o.authorize_url ?? '', hint: t('Must stay on the same host.') },
      { name: 'token_url', label: t('Token URL'), value: o.token_url ?? '' },
      { name: 'userinfo_url', label: t('User info URL'), value: o.userinfo_url ?? '' },
      { name: 'scopes', label: t('Scopes'), type: 'tags', optional: true, tags: o.scopes ?? [] },
      { name: 'claim_subject', label: t('User ID member'), value: o.claims?.subject ?? '' },
      { name: 'claim_email', label: t('Email member'), optional: true, value: o.claims?.email ?? '' },
      { name: 'claim_email_verified', label: t('Email verified member'), optional: true, value: o.claims?.email_verified ?? '', hint: t('Empty: the email is never trusted.') },
      { name: 'claim_name', label: t('Name member'), optional: true, value: o.claims?.name ?? '' },
      ...(conn.organization_id ? [{ name: 'claim_groups', label: t('Groups member'), optional: true, value: o.claims?.groups ?? '', hint: t('Dotted path to the user\'s groups in the user info JSON.') }] : []),
    )
  }
  fields.push({ name: 'update_profile', label: t('Keep profiles in sync'), type: 'checkbox', value: !!conn.update_profile, hint: t('Update the user\'s name, and the email of passwordless accounts, at every sign-in.') })
  if (!conn.organization_id) return [...fields,
    { name: 'link_email', label: t('Link existing accounts by verified email'), type: 'checkbox', value: !!conn.link_email },
    { name: 'signup', label: t('Create accounts for new users'), type: 'checkbox', value: !!conn.signup },
    { name: 'signup_organization_id', label: t('Sign-up organization'), type: 'select', optional: true, value: conn.signup_organization_id ?? '', selectPath: `${base}/organizations`, selectMap: named, hint: t('Required for sign-up.') },
    ...(conn.signup_organization_id ? [{ name: 'signup_group_id', label: t('Sign-up default group'), type: 'select' as const, optional: true, value: conn.signup_group_id ?? '', selectPath: `${base}/organizations/${conn.signup_organization_id}/groups`, selectMap: named, hint: t('Save a new organization first to pick one of its groups.') }] : []),
  ]
  return [...fields,
    { name: 'jit_provisioning', label: t('Just-in-time provisioning'), type: 'checkbox', value: conn.jit_provisioning },
    { name: 'jit_group_id', label: t('Default group'), type: 'select', optional: true, value: conn.jit_group_id ?? '', selectPath: `${base}/organizations/${conn.organization_id}/groups`, selectMap: named, hint: t('Users provisioned on first login join this operator-managed group.') },
    { name: 'enforcement', label: t('Enforcement'), type: 'dropdown', value: conn.enforcement, options: [{ label: t('Optional'), value: 'optional' }, { label: t('Enforced'), value: 'enforced' }] },
    { name: 'link_email', label: t('Link members by email'), type: 'checkbox', value: !!conn.link_email, hint: t('A member whose provider email is on the organization\'s verified domains signs in to their account, even without just-in-time provisioning.') },
  ]
}

// connectionPatch sends only what the form may change; an empty default
// group clears it.
export function connectionPatch(conn: ConnectionDetail, values: Record<string, string | boolean>) {
  const patch: Record<string, unknown> = {}
  if (values.name !== conn.name) patch.name = values.name
  if (values.client_secret) patch.client_secret = values.client_secret
  if (conn.provider === 'apple' && typeof values.key_id === 'string' && values.key_id !== (conn.options?.key_id ?? '')) patch.options = { ...conn.options, key_id: values.key_id }
  if (typeof values.tenants === 'string') {
    const next = values.tenants.split(',').map(part => part.trim()).filter(Boolean)
    if (next.join(',') !== (conn.options?.tenants ?? []).join(',')) patch.options = { ...conn.options, tenants: next }
  }
  if (typeof values.domains === 'string') {
    const next = values.domains.split(',').map(d => d.trim()).filter(Boolean)
    if (next.join(',') !== (conn.options?.domains ?? []).join(',')) patch.options = { ...conn.options, domains: next }
  }
  if (conn.provider === 'saml' && typeof values.name_id_format === 'string') {
    // New XML replaces the metadata; a URL is refetched at every save (a
    // rotated IdP certificate); with neither, the stored XML stays.
    const str = (key: string) => typeof values[key] === 'string' ? (values[key] as string).trim() : ''
    const o = conn.options ?? {}
    const xml = str('metadata_xml'), url = str('metadata_url')
    const next = samlOptions({ metadata_url: url, metadata_xml: xml || (url ? '' : o.metadata_xml ?? ''), name_id_format: str('name_id_format'), attr_subject: str('attr_subject'), attr_email: str('attr_email'), attr_name: str('attr_name'), attr_groups: str('attr_groups'), sign_requests: values.sign_requests === true, single_logout: values.single_logout === true, idp_initiated_client_id: str('idp_initiated_client_id') })
    const was = samlOptions({ metadata_url: o.metadata_url ?? '', metadata_xml: o.metadata_url ? '' : o.metadata_xml ?? '', name_id_format: o.name_id_format || 'unspecified', attr_subject: o.attributes?.subject ?? '', attr_email: o.attributes?.email ?? '', attr_name: o.attributes?.name ?? '', attr_groups: o.attributes?.groups ?? '', sign_requests: !!o.sign_requests, single_logout: !!o.single_logout, idp_initiated_client_id: o.idp_initiated_client_id ?? '' })
    if (xml || url || JSON.stringify(next) !== JSON.stringify(was)) patch.options = next
  }
  if (conn.provider === 'ldap' && typeof values.ldap_url === 'string') {
    const str = (key: string) => typeof values[key] === 'string' ? values[key] as string : ''
    const o = conn.options ?? {}
    const next = ldapOptions({ ldap_url: str('ldap_url'), start_tls: values.start_tls === true, bind_dn: str('bind_dn'), user_base_dn: str('user_base_dn'), user_filter: str('user_filter'), ca_pem: str('ca_pem'), attr_subject: str('attr_subject'), attr_email: str('attr_email'), attr_name: str('attr_name'), attr_groups: str('attr_groups') })
    const was = ldapOptions({ ldap_url: o.url ?? '', start_tls: !!o.start_tls, bind_dn: o.bind_dn ?? '', user_base_dn: o.user_base_dn ?? '', user_filter: o.user_filter ?? '', ca_pem: o.ca_pem ?? '', attr_subject: o.attributes?.subject ?? '', attr_email: o.attributes?.email ?? '', attr_name: o.attributes?.name ?? '', attr_groups: o.attributes?.groups ?? '' })
    if (JSON.stringify(next) !== JSON.stringify(was)) patch.options = next
    if (!next.bind_dn) delete patch.client_secret
  }
  if (conn.provider === 'oauth2' && typeof values.authorize_url === 'string') {
    const str = (key: string) => typeof values[key] === 'string' ? values[key] as string : ''
    const next = oauth2Options({
      authorize_url: str('authorize_url'), token_url: str('token_url'), userinfo_url: str('userinfo_url'),
      scopes: str('scopes').split(',').map(part => part.trim()).filter(Boolean),
      claim_subject: str('claim_subject'), claim_email: str('claim_email'), claim_email_verified: str('claim_email_verified'), claim_name: str('claim_name'), claim_groups: str('claim_groups'),
    })
    const was = conn.options ?? {}
    if (JSON.stringify(next) !== JSON.stringify(oauth2Options({
      authorize_url: was.authorize_url ?? '', token_url: was.token_url ?? '', userinfo_url: was.userinfo_url ?? '', scopes: was.scopes ?? [],
      claim_subject: was.claims?.subject ?? '', claim_email: was.claims?.email ?? '', claim_email_verified: was.claims?.email_verified ?? '', claim_name: was.claims?.name ?? '', claim_groups: was.claims?.groups ?? '',
    }))) patch.options = next
  }
  if (typeof values.groups_claim === 'string' && values.groups_claim.trim() !== (conn.options?.groups_claim ?? '')) {
    const { groups_claim: _, ...rest } = (patch.options ?? conn.options ?? {}) as Record<string, unknown>
    patch.options = values.groups_claim.trim() ? { ...rest, groups_claim: values.groups_claim.trim() } : rest
  }
  if (values.update_profile !== undefined && values.update_profile !== !!conn.update_profile) patch.update_profile = values.update_profile
  if (typeof values.prompt === 'string') {
    // The prompt rides on whatever options the other fields produced.
    const next = values.prompt === 'auto' ? '' : values.prompt
    if (next !== (conn.options?.prompt ?? '')) {
      const { prompt: _, ...rest } = (patch.options ?? conn.options ?? {}) as Record<string, unknown>
      patch.options = next ? { ...rest, prompt: next } : rest
    }
  }
  if (values.link_email !== undefined && values.link_email !== !!conn.link_email) patch.link_email = values.link_email
  if (!conn.organization_id) {
    if (values.signup !== undefined && values.signup !== !!conn.signup) patch.signup = values.signup
    const org = values.signup ? values.signup_organization_id : ''
    if (values.signup && org !== (conn.signup_organization_id ?? '')) { patch.signup_organization_id = org; patch.signup_group_id = '' }
    else if (values.signup && values.signup_group_id !== undefined && values.signup_group_id !== (conn.signup_group_id ?? '')) patch.signup_group_id = values.signup_group_id
  }
  if (conn.organization_id) {
    if (values.jit_provisioning !== conn.jit_provisioning) patch.jit_provisioning = values.jit_provisioning
    // The default group applies only with JIT: turning JIT off clears it.
    const group = values.jit_provisioning ? values.jit_group_id : ''
    if (group !== (conn.jit_group_id ?? '')) patch.jit_group_id = group
    if (values.enforcement !== conn.enforcement) patch.enforcement = values.enforcement
  }
  return patch
}

// GroupMappingDialog edits the connection's group mappings; saving sends
// the whole list (an empty one clears it).
function GroupMappingDialog({ base, conn, onClose, onSaved }: { base: string; conn: ConnectionDetail; onClose: () => void; onSaved: () => void }) {
  const [rows, setRows] = useState<GroupMappingRow[]>(conn.group_mappings ?? [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const groups = groupSource(base, conn.organization_id ?? '')
  return <Dialog open onOpenChange={open => { if (!open && !busy) onClose() }}>
    <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
      <DialogTitle className="text-base font-semibold">{t('Group mapping')}</DialogTitle>
      <DialogDescription className="text-muted-foreground">{t('Send a value of the identity provider\'s groups to an operator-managed group of the organization. Groups managed by a SCIM directory cannot be mapped.')}</DialogDescription>
      <form className="space-y-4" onSubmit={async e => {
        e.preventDefault()
        if (busy) return
        const filled = mappingRows(rows)
        if (filled.length !== rows.length) { setError(t('Fill in the value and the group of every mapping, or remove it.')); return }
        setBusy(true); setError('')
        try {
          await api.patch(`${base}/federation-connections/${conn.id}`, { group_mappings: filled })
          toast.success(t('Group mapping saved'))
          onSaved()
        } catch (err) { setError(message(err)) } finally { setBusy(false) }
      }}>
        <GroupMappingEditor id="mapping" groups={groups} rows={rows} onChange={setRows} disabled={busy} />
        {error && <p className="text-sm text-destructive">{error}</p>}
        <div className="flex justify-end gap-2 border-t pt-4">
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>{t('Cancel')}</Button>
          <Button type="submit" disabled={busy}>{busy ? t('Saving…') : t('Save')}</Button>
        </div>
      </form>
    </DialogContent>
  </Dialog>
}

function InfoCard({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return <div className="rounded-lg border bg-card p-4">
    <p className="text-xs font-medium text-muted-foreground">{label}</p>
    <p className={`mt-1 text-sm ${mono ? 'break-all font-mono' : ''}`}>{value}</p>
  </div>
}

function LinkIdentityDialog({ base, connectionId, onClose, onLinked }: { base: string; connectionId: string; onClose: () => void; onLinked: () => void }) {
  const [userId, setUserId] = useState('')
  const [subject, setSubject] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  return <Dialog open onOpenChange={open => { if (!open) onClose() }}>
    <DialogContent>
      <DialogTitle className="text-base font-semibold">{t('Link external identity')}</DialogTitle>
      <DialogDescription className="text-muted-foreground">{t('Link a user to this provider by their external subject identifier.')}</DialogDescription>
      <form className="space-y-4" onSubmit={async e => {
        e.preventDefault()
        if (!userId || !subject.trim() || busy) return
        setBusy(true); setError('')
        try {
          await api.post(`${base}/external-identities`, { connection_id: connectionId, user_id: userId, subject: subject.trim() })
          toast.success(t('Identity linked'))
          onLinked()
        } catch (err) { setError(message(err)) } finally { setBusy(false) }
      }}>
        <div className="space-y-1.5">
          <label className="text-sm font-medium">{t('User')}</label>
          <SearchSelect
            name="user_id"
            path={`${base}/users`}
            mapItem={named}
            required
            disabled={busy}
            placeholder={t('Search users…')}
            onChange={setUserId}
          />
        </div>
        <div className="space-y-1.5">
          <label className="text-sm font-medium">{t('External subject')}</label>
          <Input
            value={subject}
            onChange={e => setSubject(e.target.value)}
            required
            disabled={busy}
            placeholder="e.g. 110248495921238986420"
          />
          <p className="text-xs text-muted-foreground">{t('The unique identifier from the identity provider (OIDC sub claim).')}</p>
        </div>
        {error && <p className="text-sm text-destructive">{error}</p>}
        <div className="flex justify-end gap-2 border-t pt-4">
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>{t('Cancel')}</Button>
          <Button type="submit" disabled={busy || !userId || !subject.trim()}>{busy ? t('Linking…') : t('Link')}</Button>
        </div>
      </form>
    </DialogContent>
  </Dialog>
}
