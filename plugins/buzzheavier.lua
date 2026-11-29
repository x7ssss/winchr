-- Buzzheavier direct download resolver plugin for winchr

local function to_absolute(base_origin, candidate)
    if type(candidate) ~= "string" or candidate == "" then
        return nil
    end
    if candidate:match("^https?://") then
        return candidate
    end
    if candidate:sub(1, 2) == "//" then
        local scheme = base_origin:match("^(https?)://") or "https"
        return scheme .. ":" .. candidate
    end
    if candidate:sub(1, 1) == "/" then
        return base_origin .. candidate
    end
    return base_origin .. "/" .. candidate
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
    name = "Buzzheavier",
    version = "0.3.0",
    domains = { "buzzheavier.com", "bzzhr.co" },
    resolve = function(url)
        local clean = url:gsub("#.*$", "")
        local origin = clean:match("^(https?://[^/]+)") or "https://buzzheavier.com"

        local page = winchr.http_get(clean, {
            ["User-Agent"] = "Mozilla/5.0",
            ["Accept"] = "text/html,application/xhtml+xml,*/*",
        })
        if not page or page.status < 200 or page.status >= 300 then
            error("buzzheavier: page returned HTTP " .. tostring(page and page.status or "error"))
        end

        local filename = nil
        local h1_nodes = winchr.html_select(page.body, "h1")
        if #h1_nodes > 0 then
            filename = trim(h1_nodes[1].text)
        end
        if not filename then
            local title_nodes = winchr.html_select(page.body, "title")
            if #title_nodes > 0 then
                filename = trim(title_nodes[1].text)
            end
        end

        local hx_endpoint = nil
        local hx_nodes = winchr.html_select(page.body, "[hx-get]")
        for _, node in ipairs(hx_nodes) do
            local candidate = node.attrs and node.attrs["hx-get"]
            if candidate and candidate:find("download", 1, true) then
                hx_endpoint = to_absolute(origin, candidate)
                break
            end
        end
        if not hx_endpoint then
            hx_endpoint = clean:gsub("/+$", "") .. "/download"
        end

        local dl_res = winchr.http_get(hx_endpoint, {
            ["User-Agent"] = "Mozilla/5.0",
            ["Referer"] = clean,
            ["HX-Current-URL"] = clean,
            ["HX-Request"] = "true",
        })
        if not dl_res or dl_res.status >= 400 then
            error("buzzheavier: download endpoint returned HTTP " .. tostring(dl_res and dl_res.status or "error"))
        end

        local redirect = dl_res.headers and (dl_res.headers["hx-redirect"] or dl_res.headers["location"])
        local direct_url = to_absolute(origin, redirect)

        if not direct_url then
            local anchors = winchr.html_select(dl_res.body, "a[href]")
            for _, a in ipairs(anchors) do
                local href = a.attrs and a.attrs.href
                if href and href:match("^https?://") then
                    direct_url = href
                    break
                end
            end
        end
        if not direct_url then
            direct_url = dl_res.body:match("(https?://[^\"'%s<>]+)")
        end
        if not direct_url then
            error("buzzheavier: direct download URL not found")
        end

        return {
            url = direct_url,
            filename = filename,
            headers = { ["Referer"] = clean },
        }
    end,
}
