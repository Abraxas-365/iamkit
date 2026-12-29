// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SearchSelect } from './search-select'

const fetchMock = vi.fn()
const uuid = '0190a1b2-0000-7000-8000-000000000001'
let items: Record<string, unknown>[]
beforeEach(() => {
  items = [{ id: 'o1', name: 'Acme' }, { id: 'o2', name: 'Globex' }]
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockImplementation(async (url: string) => {
    const [path, query = ''] = url.split('?')
    if (path.endsWith(`/orgs/${uuid}`)) return Response.json({ id: uuid, name: 'Initech' })
    if (!path.endsWith('/orgs')) return Response.json({ error: { message: 'not found' } }, { status: 404 })
    const search = new URLSearchParams(query).get('search')?.toLowerCase() ?? ''
    return Response.json({ items: items.filter(i => String(i.name).toLowerCase().includes(search)) })
  })
})
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.resetAllMocks() })
const box = () => screen.getByRole<HTMLInputElement>('combobox')

it('searches on the server and reports the ID of the name picked', async () => {
  const u = userEvent.setup(), onChange = vi.fn()
  render(<SearchSelect path="/orgs" onChange={onChange} />)
  expect(fetchMock).not.toHaveBeenCalled()
  await u.click(box())
  await screen.findByRole('option', { name: 'Acme' })
  await u.type(box(), 'glo')
  await waitFor(() => expect(screen.queryByRole('option', { name: 'Acme' })).toBeNull())
  await u.click(await screen.findByRole('option', { name: 'Globex' }))
  expect(onChange).toHaveBeenLastCalledWith('o2', { id: 'o2', name: 'Globex' })
  expect(box().value).toBe('Globex')
  await u.click(screen.getByRole('button', { name: /Clear selection/ }))
  expect(onChange).toHaveBeenLastCalledWith('', undefined)
})

it('names a preselected value that is not among the options, never showing its ID', async () => {
  render(<SearchSelect path="/orgs" defaultValue={uuid} />)
  expect(box().value).not.toContain(uuid)
  await waitFor(() => expect(box().value).toBe('Initech'))
  cleanup()
  render(<SearchSelect path="/orgs" defaultValue="0190a1b2-0000-7000-8000-000000000002" />)
  await waitFor(() => expect(box().value).toBe('Unavailable'))
})

it('does not take typed text, such as an ID, as a value', async () => {
  const u = userEvent.setup(), onChange = vi.fn()
  render(<form><SearchSelect path="/orgs" name="organization_id" required onChange={onChange} /></form>)
  await u.click(box())
  await u.type(box(), uuid)
  await screen.findByText('No matches found')
  await u.keyboard('{Enter}')
  await u.tab()
  expect(onChange).not.toHaveBeenCalled()
  expect(box().value).toBe('')
  expect(box().required).toBe(true)
  expect(document.querySelector<HTMLInputElement>('input[name="organization_id"]')!.value).toBe('')
})

it('works with the keyboard and skips disabled options', async () => {
  const u = userEvent.setup(), onChange = vi.fn()
  render(<SearchSelect options={[{ id: 'a', label: 'One' }, { id: 'b', label: 'Two', disabled: true }, { id: 'c', label: 'Three' }]} onChange={onChange} />)
  await u.click(box())
  await u.keyboard('{ArrowDown}{Enter}')
  expect(onChange).not.toHaveBeenCalled()
  await u.keyboard('{ArrowDown}{Enter}')
  expect(onChange).toHaveBeenCalledWith('c', undefined)
  expect(box().value).toBe('Three')
})

it('says so when the options cannot be loaded', async () => {
  const u = userEvent.setup()
  render(<SearchSelect load={() => Promise.reject(new Error('down'))} />)
  await u.click(box())
  expect(await screen.findByText('Could not load the options')).toBeTruthy()
})
