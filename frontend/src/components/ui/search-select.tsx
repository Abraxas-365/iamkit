import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { ChevronDown, X } from 'lucide-react'
import { cn } from '@/lib/utils'
import { api } from '@/lib/api'
import { t } from '@/lib/i18n'

export interface SearchOption {
  id: string
  label: string
  inactive?: boolean
  /** A short note beside the label (e.g. "Assigned"). */
  hint?: string
  /** Listed but not selectable; say why in `hint`. */
  disabled?: boolean
  /** Tells options with the same label apart; default the start of the ID. */
  code?: string
}
export type SearchItem = Record<string, unknown>

/** Where the options come from: a collection of the management API, another
 * source (`load`), or a list already in memory (`options`). */
export interface SearchSource {
  /** Management API collection to search (`?search=&limit=`); a preselected
   * value is named by reading `<path>/<id>`. */
  path?: string
  /** Extra query parameters sent with every search (e.g. a filter). */
  params?: Record<string, string>
  /** Another source than `path`: another API client, or merged lists. */
  load?: (search: string, signal: AbortSignal) => Promise<SearchItem[]>
  /** Reads one item, to name a preselected value (default `<path>/<id>`). */
  resolve?: (id: string, signal: AbortSignal) => Promise<SearchItem | undefined>
  /** A list already in memory, filtered here. */
  options?: SearchOption[]
  /** Map source items to options. */
  mapItem?: (item: SearchItem) => SearchOption
  placeholder?: string
  /** Shown instead of "No matches found" before anything is typed. */
  prompt?: string
}

interface SearchSelectProps extends SearchSource {
  name?: string
  id?: string
  /** Controlled value; without it the component keeps its own. */
  value?: string
  defaultValue?: string
  /** Name of `value` (or `defaultValue`), when the caller already has it. */
  selectedLabel?: string
  required?: boolean
  disabled?: boolean
  className?: string
  'aria-label'?: string
  /** Called when the selected value changes ('' when cleared), with the item
   * of the source it stands for. */
  onChange?: (value: string, item?: SearchItem) => void
}

const DEBOUNCE_MS = 250
const LIMIT = 25
const LIST_HEIGHT = 200

const plain = (item: SearchItem): SearchOption => ({ id: String(item.id), label: String(item.name || item.id) })

/** SearchSelect picks one entity by name: people never type or read an ID.
 * Options are searched on the server as they type, and a selected value is
 * always shown by its name, even when it is not among the options loaded. */
export function SearchSelect({ path, params: extra, load, resolve, options: local, mapItem = plain, prompt, name, id, value, defaultValue = '', selectedLabel, required, disabled, placeholder, className, onChange, 'aria-label': ariaLabel }: SearchSelectProps) {
  const listId = useId()
  // Raw items are kept and mapped on render, so a mapItem that depends on
  // later-loaded state (e.g. an "Assigned" hint) stays current.
  const [items, setItems] = useState<SearchItem[]>([])
  const [loading, setLoading] = useState(false)
  const [failed, setFailed] = useState(false)
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const [own, setOwn] = useState(defaultValue)
  const [known, setKnown] = useState<SearchOption | null>(null)
  const [position, setPosition] = useState<React.CSSProperties>({})
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLUListElement>(null)

  const remote = !local
  const selected = value ?? own
  const text = query.trim().toLowerCase()
  const options = local ? local.filter(o => !text || o.label.toLowerCase().includes(text)) : items.map(mapItem)
  const given = selectedLabel && selected === (value ?? defaultValue) ? { id: selected, label: selectedLabel } as SearchOption : undefined
  const current = !selected ? undefined : (local ?? options).find(o => o.id === selected) ?? (known?.id === selected ? known : given)
  // Two entities may share a name: only then is something else shown.
  const repeated = (o: SearchOption) => options.some(x => x.id !== o.id && x.label === o.label)
  // The options listed answer an earlier search than the one typed.
  const pending = remote && (loading || query.trim() !== search)

  useEffect(() => {
    const timer = setTimeout(() => setSearch(query.trim()), DEBOUNCE_MS)
    return () => clearTimeout(timer)
  }, [query])

  const source = useRef({ load, resolve, mapItem })
  source.current = { load, resolve, mapItem }
  const extraKey = extra ? new URLSearchParams(extra).toString() : ''

  // Options are read when the list opens, then for every search.
  useEffect(() => {
    if (!open || !remote) return
    const controller = new AbortController()
    setLoading(true); setFailed(false)
    const params = new URLSearchParams(extraKey)
    if (search) params.set('search', search)
    params.set('limit', String(LIMIT))
    const request = source.current.load ? source.current.load(search, controller.signal) : api.list<SearchItem>(`${path}?${params}`, controller.signal).then(r => r.data)
    request
      .then(data => { if (!controller.signal.aborted) { setItems(data); setActive(0); setLoading(false) } })
      .catch(() => { if (!controller.signal.aborted) { setItems([]); setFailed(true); setLoading(false) } })
    return () => controller.abort()
  }, [open, remote, path, extraKey, search])

  // A preselected value is named by reading it: it may be on any page.
  const unnamed = remote && !!selected && !current
  useEffect(() => {
    if (!unnamed) return
    const controller = new AbortController()
    const missing = { id: selected, label: t('Unavailable') }
    const read = source.current.resolve ? source.current.resolve(selected, controller.signal)
      : path ? api.get<SearchItem>(`${path}/${encodeURIComponent(selected)}`, controller.signal) : Promise.reject(new Error('no source'))
    read.then(out => {
      if (controller.signal.aborted) return
      const item = Array.isArray(out?.items) ? out.items[0] as SearchItem | undefined : out
      const option = item && source.current.mapItem(item)
      setKnown(option?.id === selected ? option : missing)
    }).catch(() => { if (!controller.signal.aborted) setKnown(missing) })
    return () => controller.abort()
  }, [unnamed, selected, path])

  // The list is fixed to the input so it escapes overflow containers; placed
  // before the paint, or it would flash at the bottom of the page.
  useLayoutEffect(() => {
    if (!open) return
    const place = () => {
      const rect = inputRef.current?.getBoundingClientRect()
      if (!rect) return
      const width = Math.max(rect.width, 240)
      const above = rect.bottom + LIST_HEIGHT > window.innerHeight && rect.top > LIST_HEIGHT
      setPosition({
        position: 'fixed', width, left: Math.max(8, Math.min(rect.left, window.innerWidth - width - 8)),
        ...(above ? { bottom: window.innerHeight - rect.top + 4 } : { top: rect.bottom + 4 }),
      })
    }
    place()
    window.addEventListener('scroll', place, true)
    window.addEventListener('resize', place)
    return () => { window.removeEventListener('scroll', place, true); window.removeEventListener('resize', place) }
  }, [open])

  useEffect(() => { if (open) listRef.current?.children[active]?.scrollIntoView?.({ block: 'nearest' }) }, [open, active])

  function show() { if (disabled || open) return; setQuery(''); setSearch(''); setActive(0); setOpen(true) }
  function pick(option: SearchOption | null) {
    if (option?.disabled) return
    setKnown(option); setOwn(option?.id ?? ''); setOpen(false); setQuery('')
    onChange?.(option?.id ?? '', option && remote ? items.find(i => mapItem(i).id === option.id) : undefined)
  }
  function onKeyDown(e: React.KeyboardEvent) {
    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); show() }
      else if (e.key === 'Backspace' || e.key === 'Delete' || (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey)) show()
      return
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      if (options.length) setActive(i => (i + (e.key === 'ArrowDown' ? 1 : -1) + options.length) % options.length)
    } else if (e.key === 'Enter') {
      // Never submits the form with a half-typed search.
      e.preventDefault()
      if (!pending && options[active]) pick(options[active])
    } else if (e.key === 'Escape') {
      // Closes the list, not the dialog around it.
      e.preventDefault(); e.stopPropagation(); setOpen(false)
    }
  }

  const note = failed ? t('Could not load the options') : options.length ? '' : pending ? t('Searching…') : prompt && !text ? prompt : t('No matches found')
  const closed = current ? `${current.label}${current.inactive ? ` (${t('Inactive')})` : ''}` : !selected ? '' : local ? t('Unavailable') : t('Loading…')
  const clearable = !required && !disabled && !!selected && !open

  return <div className="relative">
    {name && <input type="hidden" name={name} value={selected} />}
    <input
      ref={inputRef} id={id} type="text" role="combobox" autoComplete="off" spellCheck={false}
      aria-label={ariaLabel} aria-expanded={open} aria-autocomplete="list" aria-controls={open ? listId : undefined}
      aria-activedescendant={open && options[active] ? `${listId}-${active}` : undefined}
      required={required && !selected}
      disabled={disabled}
      placeholder={placeholder ?? t('Search…')}
      title={open ? undefined : closed || undefined}
      className={cn('h-8 w-full min-w-0 rounded-lg border border-input bg-transparent py-1 pr-8 pl-2.5 text-sm font-normal text-foreground outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:opacity-50 dark:bg-input/30', !open && 'truncate', className)}
      value={open ? query : closed}
      onClick={show} onPaste={show} onBlur={() => setOpen(false)} onKeyDown={onKeyDown}
      onChange={e => { setQuery(e.target.value); setActive(0); setOpen(true) }}
    />
    {!clearable && <ChevronDown aria-hidden className={cn('pointer-events-none absolute top-1/2 right-2 size-3.5 -translate-y-1/2 text-muted-foreground', disabled && 'opacity-50')} />}
    {clearable && <button type="button" aria-label={`${t('Clear selection')}: ${closed}`} className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-muted-foreground outline-none hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50"
      onMouseDown={e => e.preventDefault()} onClick={e => { e.preventDefault(); pick(null) }}><X className="size-3.5" aria-hidden /></button>}
    {/* Mouse downs keep the focus in the input, so blur means "left the field". */}
    {open && createPortal(<div style={position} className="pointer-events-auto z-[100] overflow-hidden rounded-lg border bg-popover text-sm text-popover-foreground shadow-lg" onMouseDown={e => e.preventDefault()}>
      <ul ref={listRef} id={listId} role="listbox" aria-label={t('Options')} className={cn('max-h-48 overflow-auto py-1', !options.length && 'hidden')}>
        {options.map((o, i) => <li key={o.id} id={`${listId}-${i}`} role="option" aria-selected={o.id === selected} aria-disabled={o.disabled || undefined}
          className={cn('px-3 py-1.5', o.disabled ? 'cursor-not-allowed opacity-50' : 'cursor-pointer', i === active && 'bg-accent', o.id === selected && 'font-medium')}
          onMouseMove={() => { if (i !== active) setActive(i) }}
          onMouseDown={e => { e.preventDefault(); pick(o) }}>
          <span>{o.label}</span>
          {o.inactive && <span className="ml-2 rounded bg-muted px-1.5 py-0.5 text-xs text-muted-foreground">{t('Inactive')}</span>}
          {o.hint && <span className="ml-2 rounded bg-muted px-1.5 py-0.5 text-xs text-muted-foreground">{o.hint}</span>}
          {repeated(o) && <span className="ml-2 font-mono text-xs text-muted-foreground">{o.code ?? `${o.id.slice(0, 8)}…`}</span>}
        </li>)}
      </ul>
      {note && <p role="status" className="px-3 py-2 text-xs text-muted-foreground">{note}</p>}
      {remote && !note && items.length >= LIMIT && <p className="border-t px-3 py-1.5 text-xs text-muted-foreground">{t('Type to find more.')}</p>}
    </div>, document.body)}
  </div>
}
