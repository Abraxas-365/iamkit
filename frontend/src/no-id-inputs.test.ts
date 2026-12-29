import { readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'
import ts from 'typescript'
import { expect, it } from 'vitest'

// People never type, paste or read an ID to fill a field: every IAMKit entity
// is picked by name with SearchSelect. This walks the source and fails on the
// ways that rule gets broken.

const root = import.meta.dirname

// IDs another system issued (or the operator's own), which IAMKit cannot list.
const external = new Set([
  'tenant_id', 'team_id', 'key_id', // Microsoft and Apple
  'client_id', // our client at an identity provider
  'entity_id', // SAML
  'external_id', // the operator's own reference
])
// Names of attributes and claims, not IDs.
const attributes = new Set(['attr_subject', 'claim_subject'])
// Short lists fixed in the code, not entities.
const catalogs = ['scimGuides', 'SMTP_PRESETS', '(locales.length']

const text = (node?: ts.Node) => node?.getText() ?? ''
const literal = (node?: ts.Node) => node && ts.isStringLiteralLike(node) ? node.text : node && ts.isAsExpression(node) ? text(node.expression).replace(/['"]/g, '') : ''
/** idIn finds an entity ID named in code: `user_id`, `user.id`, "User ID". */
function idIn(code: string) {
  code = code.replace(/\b(Entra|[Tt]enant) IDs?\b/g, '') // Microsoft's product, and its tenants
  const names = code.match(/[a-z]+(?:_[a-z]+)*_ids?\b/g) ?? []
  if (names.length) return names.find(n => !external.has(n))
  return /\bIDs?\b/.test(code) && ![...external, ...attributes].some(n => code.includes(n)) ? 'ID' : undefined
}

function problems(name: string, code: string) {
  const file = ts.createSourceFile(name, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const out: string[] = []
  const report = (node: ts.Node, why: string) => out.push(`${name}:${file.getLineAndCharacterOfPosition(node.getStart()).line + 1} ${why}`)
  const visit = (node: ts.Node) => {
    if (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) {
      const attr = (key: string) => node.attributes.properties.find((p): p is ts.JsxAttribute => ts.isJsxAttribute(p) && p.name.getText() === key)
      const tag = text(node.tagName)
      if (/^(input|Input|textarea|Textarea|TagInput)$/.test(tag) && !/hidden|checkbox|radio/.test(text(attr('type'))) && !(attr('disabled') && !attr('disabled')!.initializer)) {
        const found = idIn(['name', 'id', 'value', 'aria-label', 'placeholder', 'onChange'].map(k => text(attr(k))).join(' '))
        if (found) report(node, `<${tag}> asks for "${found}": use SearchSelect`)
      }
      if (tag === 'option' && /\.id\b|_id\b/.test(text(attr('value')))) {
        let list: ts.Node = node
        while (list.parent && !(ts.isCallExpression(list) && text(list.expression).endsWith('.map'))) list = list.parent
        if (!catalogs.some(c => text(list).startsWith(c))) report(node, 'a native <select> lists entities: use SearchSelect')
      }
    }
    if (ts.isObjectLiteralExpression(node)) {
      const prop = (key: string) => node.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === key)?.initializer
      const field = literal(prop('name')), type = literal(prop('type'))
      if (field && prop('label') && type !== 'select' && !attributes.has(field)) {
        const found = idIn(external.has(field) ? field : `${field} ${text(prop('label'))}`)
        if (found) report(node, `the field "${field}" asks for an ID: use type 'select'`)
      }
      if (type === 'dropdown' && /\.id\b/.test(text(prop('options')))) report(node, `the dropdown "${field}" lists entities: use type 'select'`)
    }
    ts.forEachChild(node, visit)
  }
  visit(file)
  return out
}

it('no field asks for an ID', () => {
  const files = readdirSync(root, { recursive: true, encoding: 'utf8' }).filter(f => f.endsWith('.tsx') && !f.endsWith('.test.tsx') && !f.startsWith(join('components', 'ui')))
  expect(files.length).toBeGreaterThan(50)
  expect(files.flatMap(f => problems(relative(root, join(root, f)), readFileSync(join(root, f), 'utf8')))).toEqual([])
})

it('finds each way of asking for one', () => {
  const count = (code: string) => problems('x.tsx', code).length
  expect(count(`<Input aria-label={t('Filter by user ID')} />`)).toBe(1)
  expect(count(`<Input value={d.user_id} />`)).toBe(1)
  expect(count(`<select>{orgs.map(o => <option key={o.id} value={o.id}>{o.name}</option>)}</select>`)).toBe(1)
  expect(count(`const f = [{ name: 'organization_id', label: t('Organization') }]`)).toBe(1)
  expect(count(`const f = [{ name: 'org', label: t('Organization ID') }]`)).toBe(1)
  expect(count(`const f = [{ name: 'from', label: t('Resource'), type: 'dropdown', options: rs.map(r => ({ value: r.id })) }]`)).toBe(1)
  expect(count(`<input type="hidden" name="user_id" />`)).toBe(0)
  expect(count(`<Input value={v.tenant_id} />`)).toBe(0)
  expect(count(`const f = [{ name: 'user_id', label: t('User'), type: 'select' }]`)).toBe(0)
})
