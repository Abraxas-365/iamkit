import { expect, it } from 'vitest'
import { attributeProblem, idpAttributes, KINDS, newAttribute, readAttribute, removeAttribute, saveAttribute } from './user-schema'

it.each(KINDS.map(k => k.kind))('reads back a %s attribute as it was saved', kind => {
  const attribute = { ...newAttribute(), name: 'a', kind, choices: kind === 'choice' ? ['x', 'y'] : [], maxLength: kind === 'text' ? '40' : '', required: true, self: 'read' as const, claim: 'c', idp: true }
  expect(readAttribute(saveAttribute(null, attribute), 'a')).toEqual(attribute)
})

it('keeps rules the form does not offer', () => {
  for (const rule of [{ $ref: '#/$defs/x' }, { type: ['string', 'null'] }, { type: 'string', minLength: 2 }, { type: 'integer', minimum: 0 }, { type: 'string', enum: ['a', 1] }, { type: 'array', items: { type: 'string' }, maxItems: 2 }]) {
    const schema = { type: 'object', properties: { a: { ...rule, 'x-iamkit-claim': 'old' } } }
    const read = readAttribute(schema, 'a')
    expect(read.kind).toBe('custom')
    expect(saveAttribute(schema, { ...read, claim: 'new' })).toEqual({ type: 'object', properties: { a: { ...rule, 'x-iamkit-claim': 'new' } } })
  }
})

it('keeps the title and description when the type changes, and drops the old rules', () => {
  const schema = { type: 'object', properties: { a: { type: 'string', pattern: '^x', title: 'A', description: 'About a' } } }
  expect(saveAttribute(schema, { ...readAttribute(schema, 'a'), kind: 'integer' })).toEqual({ type: 'object', properties: { a: { type: 'integer', title: 'A', description: 'About a' } } })
})

it('changes only the attribute and its required entry', () => {
  const schema = { type: 'object', additionalProperties: true, required: ['b', 'a'], properties: { a: { type: 'string' }, b: { type: 'boolean' } } }
  const copy = structuredClone(schema)
  expect(saveAttribute(schema, { ...readAttribute(schema, 'a'), required: false })).toEqual({ ...schema, required: ['b'] })
  expect(removeAttribute(removeAttribute(schema, 'a'), 'b')).toEqual({ type: 'object', additionalProperties: true, properties: {} })
  expect(schema).toEqual(copy)
})

it('names what to fix before saving', () => {
  const a = { ...newAttribute(), name: 'a' }
  expect(attributeProblem(a, false)).toBe('')
  expect(attributeProblem(a, true)).toContain('already exists')
  expect(attributeProblem({ ...a, idp: true, self: 'write' }, false)).toContain('identity provider')
  expect(attributeProblem({ ...a, idp: true, self: 'read' }, false)).toBe('')
  expect(attributeProblem({ ...a, kind: 'choice' }, false)).toContain('allowed value')
  for (const maxLength of ['0', '-1', '1.5', 'ten']) expect(attributeProblem({ ...a, maxLength }, false)).toContain('maximum length')
})

it('lists the attributes identity providers may fill', () => {
  expect(idpAttributes({ type: 'object', properties: { b: { type: 'string', 'x-iamkit-idp': true }, a: { title: 'A', description: 'About a', 'x-iamkit-idp': true }, c: { type: 'string' }, d: { 'x-iamkit-idp': false } } }))
    .toEqual([{ name: 'a', title: 'A', description: 'About a' }, { name: 'b', title: '', description: '' }])
  expect(idpAttributes({ type: 'object' })).toEqual([])
})
