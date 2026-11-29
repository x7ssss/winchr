-- FuckingFast direct download resolver plugin for winchr (uses configured browser TLS)

local function extract_fragment_filename(url)
    local frag = url:match("#(.+)$")
    if not frag or frag == "" then
        return nil
    end
    return frag
end

local function trim(s)
    if type(s) ~= "string" then
        return nil
    end
    local cleaned = s:gsub("^%s+", ""):gsub("%s+$", "")
    if cleaned == "" then
        return nil
    end
    return cleaned
end

return {
    name = "FuckingFast",
    version = "0.3.0",
    domains = { "fuckingfast.co" },
    resolve = function(url)
        local frag_name = extract_fragment_filename(url)
        local clean = url:gsub("#.*$", "")

        local res = winchr.http_get(clean, {
            ["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ["Accept-Language"] = "en-US,en;q=0.9",
            ["Referer"] = "https://fuckingfast.co/",
        })
        if not res or res.status < 200 or res.status >= 300 then
            error("fuckingfast: page returned HTTP " .. tostring(res and res.status or "error"))
        end

        local direct_url = res.body:match('window%.open%("([^"]+/dl/[^"]+)"')
            or res.body:match("window%.open%('([^']+/dl/[^']+)'")
            or res.body:match('(https?://[^"\'%s<>]+/dl/[^"\'%s<>]+)')

        if not direct_url then
            local anchors = winchr.html_select(res.body, "a[href]")
            for _, a in ipairs(anchors) do
                local href = a.attrs and a.attrs.href
                if href and href:find("/dl/", 1, true) then
                    direct_url = href
                    break
                end
            end
        end

        if not direct_url or direct_url == "" then
            error("fuckingfast: could not locate direct /dl/ download URL")
        end

        local filename = frag_name
        if not filename then
            local meta_title = winchr.html_select(res.body, "meta[name='title']")
            if #meta_title > 0 and meta_title[1].attrs then
                filename = trim(meta_title[1].attrs.content)
            end
        end
        if not filename then
            local title_nodes = winchr.html_select(res.body, "title")
            if #title_nodes > 0 then
                filename = trim(title_nodes[1].text)
            end
        end

        return {
            url = direct_url,
            filename = filename,
            headers = { ["Referer"] = clean },
        }
    end,
}
