-- GoFile folder/file direct resolver plugin for winchr

local function extract_content_id(url)
    return url:match("gofile%.io/d/([A-Za-z0-9_%-]+)")
        or url:match("gofile%.io/download/([A-Za-z0-9_%-]+)")
end

local function create_guest_token()
    local res = winchr.http_post("https://api.gofile.io/accounts", "{}", {
        ["Content-Type"] = "application/json",
        ["User-Agent"] = "Mozilla/5.0",
    })
    if not res or res.status < 200 or res.status >= 300 then
        return nil
    end
    local ok, parsed = pcall(winchr.json_decode, res.body)
    if not ok or type(parsed) ~= "table" or type(parsed.data) ~= "table" then
        return nil
    end
    return parsed.data.token
end

local function collect_files(node, headers, out)
    if type(node) ~= "table" then
        return
    end
    if node.type == "file" and type(node.link) == "string" and node.link ~= "" then
        table.insert(out, {
            url = node.link,
            filename = node.name,
            headers = headers,
        })
        return
    end
    if type(node.children) == "table" then
        for _, child in pairs(node.children) do
            collect_files(child, headers, out)
        end
    end
end

return {
    name = "GoFile",
    version = "0.3.0",
    domains = { "gofile.io" },
    resolve = function(url)
        local content_id = extract_content_id(url)
        if not content_id then
            error("gofile: unable to extract content ID from URL")
        end

        local token = create_guest_token()
        if not token or token == "" then
            error("gofile: unable to obtain guest account token")
        end

        local api_url = "https://api.gofile.io/contents/" .. content_id .. "?wt=4fd6sg89d7s6"
        local res = winchr.http_get(api_url, {
            ["Authorization"] = "Bearer " .. token,
            ["Origin"] = "https://gofile.io",
            ["Referer"] = "https://gofile.io/",
            ["User-Agent"] = "Mozilla/5.0",
        })
        if not res or res.status < 200 or res.status >= 300 then
            error("gofile: contents API returned HTTP " .. tostring(res and res.status or "error"))
        end

        local parsed = winchr.json_decode(res.body)
        if parsed.status ~= "ok" or type(parsed.data) ~= "table" then
            error("gofile: unexpected API status " .. tostring(parsed.status))
        end

        local dl_headers = {
            ["Cookie"] = "accountToken=" .. token,
            ["Referer"] = "https://gofile.io/",
        }
        local out = {}
        collect_files(parsed.data, dl_headers, out)
        if #out == 0 then
            error("gofile: no downloadable files found in content " .. content_id)
        end
        return out
    end,
}
