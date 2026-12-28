-- Tablo sütun genişliklerini içerik uzunluğuna göre dağıtır (uzun metinli tablolar sayfaya sığsın)
function Table(t)
  local n, w, k = #t.colspecs, {}, {}
  for i = 1, n do w[i], k[i] = 1, 1 end
  local function bak(rows)
    for _, r in ipairs(rows) do for i, c in ipairs(r.cells) do
      local s = pandoc.utils.stringify(c.contents)
      w[i] = math.max(w[i], utf8.len(s) or #s)
      for soz in s:gmatch("%S+") do k[i] = math.max(k[i], utf8.len(soz) or #soz) end
    end end
  end
  bak(t.head.rows); for _, b in ipairs(t.bodies) do bak(b.body) end
  local top = 0
  for i = 1, n do w[i] = math.max(k[i] + 2, 5 * math.sqrt(w[i])); top = top + w[i] end
  for i = 1, n do t.colspecs[i] = { t.colspecs[i][1], w[i] / top } end
  return t
end
