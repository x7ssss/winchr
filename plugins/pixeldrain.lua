-- Pixeldrain file and list resolver plugin for winchr

local function extract_host_scheme(url)
    local scheme, host = url:match("^(https?)://([^/]+)")
    return scheme or "https", host or "pixeldrain.com"
end

return {
    name = "Pixeldrain",
    version = "0.3.0",
    domains = { "pixeldrain.com", "pixeldrain.net" },
    resolve = function(url)
        local scheme, host = extract_host_scheme(url)
        local clean = url:gsub("#.*$", ""):gsub("%?.*$", "")

        local list_id = clean:match("/l/([A-Za-z0-9_%-]+)")
            or clean:match("/api/list/([A-Za-z0-9_%-]+)")
        if list_id then
            local list_url = scheme .. "://" .. host .. "/api/list/" .. list_id
            local res = winchr.http_get(list_url, { ["User-Agent"] = "Mozilla/5.0" })
            if not res or res.status < 200 or res.status >= 300 then
                error("pixeldrain: list API returned HTTP " .. tostring(res and res.status or "error"))
            end
            local data = winchr.json_decode(res.body)
            if type(data.files) ~= "table" or #data.files == 0 then
                error("pixeldrain: album list contains no files")
            end
            local out = {}
            for _, f in ipairs(data.files) do
                if type(f.id) == "string" and f.id ~= "" then
                    table.insert(out, {
                        url = scheme .. "://" .. host .. "/api/file/" .. f.id .. "?download",
                        filename = f.name,
                    })
                end
            end
            return out
        end

        local file_id = clean:match("/u/([A-Za-z0-9_%-]+)")
            or clean:match("/d/([A-Za-z0-9_%-]+)")
            or clean:match("/api/file/([A-Za-z0-9_%-]+)")
        if not file_id then
            error("pixeldrain: unable to extract file ID from URL")
        end

        local filename = nil
        local info_url = scheme .. "://" .. host .. "/api/file/" .. file_id .. "/info"
        local info_res = winchr.http_get(info_url, { ["User-Agent"] = "Mozilla/5.0" })
        if info_res and info_res.status >= 200 and info_res.status < 300 then
            local ok, info = pcall(winchr.json_decode, info_res.body)
            if ok and type(info) == "table" and type(info.name) == "string" and info.name ~= "" then
                filename = info.name
            end
        end

        return {
            url = scheme .. "://" .. host .. "/api/file/" .. file_id .. "?download",
            filename = filename,
        }
    end,
}
