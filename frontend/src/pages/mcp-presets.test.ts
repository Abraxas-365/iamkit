import { expect, it } from 'vitest'
import { clientSnippet } from './mcp-presets'

it('writes the rness plugin that connects with the fixed client', () => {
  expect(clientSnippet('rness', 'Invoices MCP', 'https://mcp.example/mcp', 'c1')).toEqual({
    file: '~/.rness/plugins/invoices-mcp.lua',
    code: `-- List it in ~/.rness/init.lua: { name = "invoices-mcp", file = "plugins/invoices-mcp.lua" }
rness.mcp.connect {
  name = "invoices-mcp",
  url = "https://mcp.example/mcp",
  auth = { client_id = "c1" },
}`,
  })
})

it('has no snippet for a client it does not know', () => {
  expect(clientSnippet('mcp_inspector', 'Invoices', 'https://mcp.example/mcp', 'c1')).toBeNull()
})
