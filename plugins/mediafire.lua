-- MediaFire direct link resolver plugin for winchr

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

local function filename_from_url_path(url)
    local name = url:match("/file/[^/]+/([^/?#]+)") or url:match("/download/[^/]+/([^/?#]+)")
    return trim(name)
end

return {
    name = "MediaFire",
    version = "0.3.0",
    domains = { "mediafire.com", "www.mediafire.com" },
    resolve = function(url)
        local res = winchr.http_get(url, {
            ["User-Agent"] = "Mozilla/5.0",
            ["Accept"] = "text/html,application/xhtml+xml,*/*",
        })
        if not res or res.status < 200 or res.status >= 300 then
            error("mediafire: page returned HTTP " .. tostring(res and res.status or "error"))
        end

        local direct_url = nil
        local buttons = winchr.html_select(res.body, "a#downloadButton")
        if #buttons > 0 and buttons[1].attrs then
            local href = buttons[1].attrs.href
            if type(href) == "string" and href:match("^https?://") then
                direct_url = href
            end
        end

        if not direct_url then
            direct_url = res.body:match('(https?://download[0-9]*%.mediafire%.com/[^"\'%s<>]+)')
        end

        if not direct_url then
            error("mediafire: could not extract direct download link")
        end

        local filename = nil
        local labels = winchr.html_select(res.body, "div.dl-btn-label")
        if #labels > 0 and labels[1].attrs then
            filename = trim(labels[1].attrs.title) or trim(labels[1].text)
        end
        if not filename then
            filename = filename_from_url_path(url)
        end

        return {
            url = direct_url,
            filename = filename,
            headers = { ["Referer"] = url },
        }
    end,
}
