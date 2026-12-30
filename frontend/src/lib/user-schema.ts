import { t } from '@/lib/i18n'

// User schema attributes as the console's form edits them: one top-level
// property of the environment's JSON Schema (see internal/iam/user/profile.go).

export type Kind = 'text' | 'choice' | 'email' | 'url' | 'date' | 'integer' | 'number' | 'boolean' | 'list' | 'custom'
export type SelfAccess = '' | 'read' | 'write'

export const KINDS: { kind: Exclude<Kind, 'custom'>; label: string }[] = [
  { kind: 'text', label: t('Text') },
  { kind: 'choice', label: t('One of a list') },
  { kind: 'email', label: t('Email address') },
  { kind: 'url', label: t('Link (https)') },
  { kind: 'date', label: t('Date') },
  { kind: 'integer', label: t('Whole number') },
  { kind: 'number', label: t('Decimal number') },
  { kind: 'boolean', label: t('Yes or no') },
  { kind: 'list', label: t('List of texts') },
]

/** Attribute is what the form edits. `custom` is a property with rules the
 * form does not offer; its rules are kept as they are. */
export interface Attribute {
  name: string
  kind: Kind
  choices: string[] // kind choice
  maxLength: string // kind text; '' = no limit
  required: boolean
  self: SelfAccess
  claim: string
  idp: boolean // filled by organizations' identity providers
}

/** ProfileAttribute is an attribute connections may map (the portal's
 * /profile-attributes; the console reads it from the schema). */
export interface ProfileAttribute { name: string; title: string; description: string }

type JSONObject = Record<string, unknown>

export const newAttribute = (): Attribute => ({ name: '', kind: 'text', choices: [], maxLength: '', required: false, self: '', claim: '', idp: false })

/** attributeName is the names the form accepts for a new attribute. */
export const attributeName = /^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/

const object = (value: unknown): JSONObject => value && typeof value === 'object' && !Array.isArray(value) ? value as JSONObject : {}
const requiredOf = (schema: JSONObject) => Array.isArray(schema.required) ? schema.required as string[] : []
const property = (schema: JSONObject, name: string) => {
  const all = object(schema.properties)
  return Object.hasOwn(all, name) ? object(all[name]) : {}
}

export const hasAttribute = (schema: JSONObject, name: string) => Object.hasOwn(object(schema.properties), name)

/** rules is the JSON Schema of a kind, without annotations. */
function rules({ kind, choices, maxLength }: Pick<Attribute, 'kind' | 'choices' | 'maxLength'>): JSONObject {
  switch (kind) {
    case 'text': return { type: 'string', ...(maxLength && { maxLength: Number(maxLength) }) }
    case 'choice': return { type: 'string', enum: choices }
    case 'email': return { type: 'string', format: 'email' }
    case 'url': return { type: 'string', format: 'uri', pattern: '^https://' }
    case 'date': return { type: 'string', format: 'date' }
    case 'list': return { type: 'array', items: { type: 'string' } }
    case 'custom': return {}
    default: return { type: kind }
  }
}

const canonical = (rule: JSONObject) => JSON.stringify(Object.entries(rule).sort(([a], [b]) => a < b ? -1 : 1))

/** readAttribute turns a schema property into the form's fields. */
export function readAttribute(schema: JSONObject, name: string): Attribute {
  const { title: _title, description: _description, 'x-iamkit-self': self, 'x-iamkit-claim': claim, 'x-iamkit-idp': idp, ...rule } = property(schema, name)
  const choices = Array.isArray(rule.enum) && rule.enum.every(v => typeof v === 'string') ? rule.enum as string[] : []
  const maxLength = typeof rule.maxLength === 'number' ? String(rule.maxLength) : ''
  const kind = KINDS.find(k => canonical(rules({ kind: k.kind, choices, maxLength })) === canonical(rule))?.kind ?? 'custom'
  return { name, kind, choices, maxLength, required: requiredOf(schema).includes(name), self: self === 'read' || self === 'write' ? self : '', claim: typeof claim === 'string' ? claim : '', idp: idp === true }
}

function withRequired(schema: JSONObject, required: string[]): JSONObject {
  const { required: _required, ...rest } = schema
  return required.length ? { ...rest, required } : rest
}

/** saveAttribute sets one property and leaves the rest of the schema as it
 * is. Without a schema it starts one that refuses undeclared attributes. */
export function saveAttribute(schema: JSONObject | null, attribute: Attribute): JSONObject {
  const base = schema ?? { type: 'object', additionalProperties: false }
  const { 'x-iamkit-self': _self, 'x-iamkit-claim': _claim, 'x-iamkit-idp': _idp, ...before } = property(base, attribute.name)
  const kept = attribute.kind === 'custom' ? before : Object.fromEntries(Object.entries(before).filter(([key]) => key === 'title' || key === 'description'))
  const next = {
    ...kept, ...rules(attribute),
    ...(attribute.self && { 'x-iamkit-self': attribute.self }),
    ...(attribute.claim && { 'x-iamkit-claim': attribute.claim }),
    ...(attribute.idp && { 'x-iamkit-idp': true }),
  }
  const others = requiredOf(base).filter(name => name !== attribute.name)
  return withRequired({ ...base, properties: { ...object(base.properties), [attribute.name]: next } }, attribute.required ? [...others, attribute.name] : others)
}

/** removeAttribute drops one property and its required entry. */
export function removeAttribute(schema: JSONObject, name: string): JSONObject {
  const properties = Object.fromEntries(Object.entries(object(schema.properties)).filter(([key]) => key !== name))
  return withRequired({ ...schema, properties }, requiredOf(schema).filter(key => key !== name))
}

/** idpAttributes lists the attributes identity providers may fill. */
export function idpAttributes(schema: JSONObject): ProfileAttribute[] {
  const text = (value: unknown) => typeof value === 'string' ? value : ''
  return Object.entries(object(schema.properties)).map(([name, p]) => ({ name, rule: object(p) })).filter(({ rule }) => rule['x-iamkit-idp'] === true)
    .sort((a, b) => a.name.localeCompare(b.name)).map(({ name, rule }) => ({ name, title: text(rule.title), description: text(rule.description) }))
}

/** attributeProblem is the first thing to fix before saving, or ''. */
export function attributeProblem(attribute: Attribute, taken: boolean): string {
  if (taken) return t('An attribute named {{name}} already exists.', { name: attribute.name })
  if (attribute.idp && attribute.self === 'write') return t('An attribute the user edits cannot be filled by an identity provider.')
  if (attribute.kind === 'choice' && !attribute.choices.length) return t('Add at least one allowed value.')
  if (attribute.kind === 'text' && attribute.maxLength && !/^[1-9]\d{0,4}$/.test(attribute.maxLength)) return t('The maximum length must be a whole number from 1 to 99999.')
  return ''
}
