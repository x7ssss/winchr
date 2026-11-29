-- Reference neutral plugin demonstrating the winchr Lua plugin contract.
-- Keep core neutral: hoster/site logic belongs strictly in sandboxed plugins.

return {
    name = "Example Direct",
    domains = { "example.org" },

    resolve = function(url)
        -- Extract a fallback filename from the trailing URL path segment.
        local filename = url:match("^https?://[^/]+/([^?#]+)$")
        if filename then
            filename = filename:match("([^/]+)$")
        end

        return {
            url = url,
            filename = filename,
            headers = {
                ["User-Agent"] = "winchr/0.1"
            }
        }
    end
}
