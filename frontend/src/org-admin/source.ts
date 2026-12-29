import type { SearchItem, SearchOption, SearchSource } from '@/components/ui/search-select'
import type { Page } from './session'

interface Client { get<T>(path: string, signal?: AbortSignal): Promise<T> }

const PAGE = 100

/** portalSource searches a collection of the organization's /admin routes.
 * Those have no single-item read for groups, roles or login clients, so a
 * preselected value is looked for in the collection. */
export function portalSource(client: Client, path: string, mapItem?: (item: SearchItem) => SearchOption): SearchSource {
  const read = (params: Record<string, string>, signal: AbortSignal) => client.get<Page<SearchItem>>(`${path}?${new URLSearchParams(params)}`, signal)
  return {
    mapItem,
    load: async (search, signal) => (await read({ limit: '25', ...(search && { search }) }, signal)).items ?? [],
    resolve: async (id, signal) => {
      for (let offset = 0; ; offset += PAGE) {
        const page = await read({ limit: String(PAGE), offset: String(offset) }, signal)
        const found = page.items?.find(item => item.id === id)
        if (found || !page.items?.length || offset + PAGE >= (page.page?.total ?? 0)) return found
      }
    },
  }
}
