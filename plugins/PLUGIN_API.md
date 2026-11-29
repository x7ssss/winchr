# winchr Lua Plugin API

`winchr` executes `.lua` hoster/resolver plugins inside a strict Lua 5.4 sandbox (`mlua`). Plugins are plain-text scripts stored in the `plugins/` directory and can be hot-reloaded without restarting the application (`POST /api/plugins/reload` or via Settings -> Plugins -> Reload).

## Security Sandbox

- Loaded standard libraries are strictly limited to:
  - `table`
  - `string`
  - `math`
  - `utf8`
- The following globals are explicitly disabled (`nil`):
  - `os`, `io`, `package`, `debug`, `dofile`, `loadfile`, `require`
- Each plugin invocation runs in an isolated VM capped at 16 MiB of Lua memory.
- Plugins have no filesystem, process, or raw socket access.

## Plugin Contract

Each `.lua` file must return a table with:

- `name` (`string`): Human-readable plugin name.
- `domains` (`table` array of strings): Host domains handled by this plugin (subdomains match automatically, e.g. `"example.org"` also matches `"dl.example.org"`).
- `resolve(url)` (`function`): Receives the grabbed URL string and returns:
  - A single resolved link table:
    ```lua
    {
      url = "https://cdn.example.org/direct/file.zip",
      filename = "file.zip", -- optional
      headers = { ["Referer"] = "https://example.org/" } -- optional
    }
    ```
  - Or a list (1-indexed array) of link tables for multi-file pages.
  - Or `nil` to decline handling the URL and fall back to direct HTTP probing.

## Host API (`winchr`)

### `winchr.http_get(url, headers_table?) -> { status, body, headers }`
Performs an HTTP(S) `GET` request through the core `reqwest` (`rustls-tls`) client. Automatically attaches matching cookies from the imported Netscape `cookies.txt` jar unless a `Cookie` header is explicitly provided.

### `winchr.http_post(url, body, headers_table?) -> { status, body, headers }`
Performs an HTTP(S) `POST` request with string `body` and optional `headers_table`, returning `{ status, body, headers }`.

### `winchr.json_decode(str) -> table`
Parses a JSON string into a Lua table/value.

### `winchr.html_select(html, css_selector) -> [{ text, attrs }]`
Parses `html` and returns an array of elements matching `css_selector`. Each item contains:
- `text` (`string`): Trimmed inner text of the element.
- `attrs` (`table`): Key-value map of the element's HTML attributes.
