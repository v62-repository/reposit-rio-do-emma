--[[
    VOLUMASCAN  ·  Roblox Vulnerability Reporter
    ----------------------------------------------------------------------
    • Varre o lugar e monta um relatorio em INGLES das vulnerabilidades.
    • Na tela pergunta:  "Atacar ou não?"
        NAO  ->  fecha normal e salva  VolumaScan_Report.txt  na pasta de transferencia
        SIM  ->  dispara os payloads de teste em cada endpoint vulneravel e salva
                 VolumaScan_AttackLog.txt  (mesma pasta)
    • Funciona no Studio (Command Bar / Play Solo) e em executor.
]]

local CONFIG = {
    DELAY    = 0.08,   -- pausa entre disparos
    MAX_FUZZ = 6,      -- payloads por endpoint
    MAX_LIST = 60,     -- itens impressos por severidade
}

local Players = game:GetService("Players")

local LocalPlayer
pcall(function() LocalPlayer = Players.LocalPlayer end)

local WAIT = (task and task.wait) or wait

--══════════════════════════════════════════════════════════════════════════
-- 0 · compatibilidade com executor
--══════════════════════════════════════════════════════════════════════════
local ENV = {}
for k, v in pairs(_G) do ENV[k] = v end
pcall(function()
    local env = getfenv(1)
    if type(env) == "table" then
        for k2, v2 in pairs(env) do
            if ENV[k2] == nil then ENV[k2] = v2 end
        end
    end
end)

local function api(name)
    if ENV[name] ~= nil then return ENV[name] end
    for _, ns in ipairs({ "syn", "fluxus", "krnl", "Secure" }) do
        local t = ENV[ns]
        if type(t) == "table" and t[name] ~= nil then return t[name] end
    end
    return nil
end

local function writeTransfer(filename, content)
    local wf = api("writefile")
    if not wf then return false end
    local ok = pcall(wf, filename, content)
    return ok
end

local function clipboard(text)
    local sc = api("setclipboard")
    if sc then pcall(sc, text) end
end

--══════════════════════════════════════════════════════════════════════════
-- 1 · scanner estatico
--══════════════════════════════════════════════════════════════════════════
local SEV_WEIGHT = { CRITICAL = 18, HIGH = 8, MEDIUM = 3, LOW = 1 }
local SEV_ORDER  = { CRITICAL = 1, HIGH = 2, MEDIUM = 3, LOW = 4 }

local KEYWORDS = {
    "coin", "cash", "money", "credit", "gem", "gold", "wallet", "balance", "currency", "dollar", "dinheiro",
    "admin", "cmd", "command", "exec", "debug", "dev", "panel", "sudo",
    "ban", "kick", "mute", "ignore",
    "buy", "purchase", "shop", "store", "redeem", "claim", "reward", "spin", "crate", "case", "chest", "item",
    "damage", "hit", "attack", "kill", "hurt",
    "teleport", "warp", "speed", "jump", "walk",
    "save", "load", "data", "profile", "level", "rank", "xp", "exp",
}

local BACKDOOR = {
    { "loadstring",      "CRITICAL", "loadstring() call — classic backdoor / payload loader pattern" },
    { "game:HttpGet",    "CRITICAL", "Runtime game:HttpGet — external payload injection" },
    { "hookmetamethod",  "CRITICAL", "Metamethod hook (executor technique) found in a game script" },
    { "getgenv",         "HIGH",     "Executor environment (getgenv) referenced from game code" },
    { "setfenv",         "HIGH",     "Function environment tampering (setfenv)" },
    { "getsenv",         "HIGH",     "Protected module environment access (getsenv)" },
    { "getfenv",         "MEDIUM",   "Environment inspection (getfenv)" },
    { "HttpService",     "MEDIUM",   "HTTP usage inside game scripts" },
    { "FireAllClients",  "MEDIUM",   "Server broadcast to every client — state leak surface" },
    { "__gc",            "MEDIUM",   "GC metatable trap (__gc) — can hijack collection" },
}

local findings, remotes = {}, {}
local stats = { re = 0, rf = 0, unr = 0, scripts = 0, bad = 0, hidden = 0 }
local counts = { CRITICAL = 0, HIGH = 0, MEDIUM = 0, LOW = 0 }

local function pathOf(inst)
    local parts, node = {}, inst
    while node and node ~= game do
        table.insert(parts, 1, node.Name)
        node = node.Parent
    end
    return table.concat(parts, "/")
end

local function add(sev, kind, inst, why, fix, armed)
    local p = type(inst) == "string" and inst or pathOf(inst)
    findings[#findings + 1] = {
        sev = sev, kind = kind, path = p,
        why = why, fix = fix, armed = armed and true or false,
    }
end

local ServerStorage, ServerScriptService
pcall(function() ServerStorage = game:GetService("ServerStorage") end)
pcall(function() ServerScriptService = game:GetService("ServerScriptService") end)

local function inServerOnly(inst)
    local node = inst
    while node do
        if node == ServerStorage or node == ServerScriptService then return true end
        node = node.Parent
    end
    return false
end

local FIX_REMOTE = "Validate every argument on the server (type, range, ownership) and rate-limit per player."

local SERVICES = {
    "ReplicatedStorage", "ReplicatedFirst", "Workspace", "StarterPlayer", "StarterPack",
    "StarterGui", "ServerStorage", "ServerScriptService", "Lighting", "SoundService",
}

for _, svcName in ipairs(SERVICES) do
    local svc
    pcall(function() svc = game:GetService(svcName) end)
    if svc then
        local okD, desc = pcall(function() return svc:GetDescendants() end)
        if okD and desc then
            for _, inst in ipairs(desc) do
                local cls = inst.ClassName

                if cls == "RemoteEvent" or cls == "UnreliableRemoteEvent" then
                    stats.re = stats.re + 1
                    if cls == "UnreliableRemoteEvent" then stats.unr = stats.unr + 1 end
                    if inServerOnly(inst) then
                        stats.hidden = stats.hidden + 1
                    else
                        remotes[#remotes + 1] = inst
                    end

                elseif cls == "RemoteFunction" then
                    stats.rf = stats.rf + 1
                    if inServerOnly(inst) then
                        stats.hidden = stats.hidden + 1
                    else
                        remotes[#remotes + 1] = inst
                    end

                elseif cls == "Script" or cls == "LocalScript" or cls == "ModuleScript" then
                    stats.scripts = stats.scripts + 1
                    local okS, src = pcall(function() return inst.Source end)
                    if okS and type(src) == "string" and #src > 0 then
                        local worst, hits = "LOW", {}

                        for _, pat in ipairs(BACKDOOR) do
                            if string.find(src, pat[1], 1, true) then
                                hits[#hits + 1] = pat[1]
                                if SEV_ORDER[pat[2]] < SEV_ORDER[worst] then worst = pat[2] end
                            end
                        end

                        local longest = 0
                        for s in string.gmatch(src, '"[^"]*"') do
                            if #s > longest then longest = #s end
                        end
                        if longest > 400 then
                            hits[#hits + 1] = "embedded_blob(" .. longest .. "B)"
                            if SEV_ORDER.HIGH < SEV_ORDER[worst] then worst = "HIGH" end
                        end

                        local numReq = src:match("require%s*%(%s*(%d+)%s*%)")
                        if numReq then
                            hits[#hits + 1] = "require(" .. numReq .. ")"
                        end

                        if #hits > 0 then
                            stats.bad = stats.bad + 1
                            add(worst, cls, inst,
                                "Script contains risk markers: " .. table.concat(hits, ", "),
                                "Audit this script, remove dynamic loading and pin every require() id.",
                                false)
                        end
                    end
                end
            end
        end
    end
end

-- remotes expostos
local function keywordsIn(name)
    local low = string.lower(name)
    local hits = {}
    for _, k in ipairs(KEYWORDS) do
        if string.find(low, k, 1, true) then hits[#hits + 1] = k end
    end
    return hits
end

for _, r in ipairs(remotes) do
    local hits = keywordsIn(r.Name)
    if #hits > 0 then
        add("HIGH", r.ClassName, r,
            "Client-callable endpoint with sensitive keywords: " .. table.concat(hits, ", ") ..
            " — server-side authority cannot be verified from the client.",
            FIX_REMOTE, true)
    else
        add("LOW", r.ClassName, r,
            "Reachable by every client; no sensitive keyword in the name (fuzzed as fallback on ATTACK).",
            FIX_REMOTE, true)
    end
end

-- segredos replicados
local SECRET_WORDS = { "apikey", "api_key", "secret", "password", "token", "webhook", "license" }
local okRS, rs = pcall(function() return game:GetService("ReplicatedStorage") end)
if okRS and rs then
    local okD, desc = pcall(function() return rs:GetDescendants() end)
    if okD and desc then
        for _, v in ipairs(desc) do
            if v:IsA("ValueBase") then
                local low = string.lower(v.Name)
                for _, w in ipairs(SECRET_WORDS) do
                    if string.find(low, w, 1, true) then
                        add("CRITICAL", "Value", v,
                            "Secret-looking value replicated to every client (" .. v.ClassName .. "): " .. v.Name,
                            "Move secrets server-side (ServerStorage / ServerScriptService); never replicate keys.",
                            false)
                        break
                    end
                end
            end
        end
    end
end

-- pontuacao
table.sort(findings, function(a, b)
    if SEV_ORDER[a.sev] ~= SEV_ORDER[b.sev] then return SEV_ORDER[a.sev] < SEV_ORDER[b.sev] end
    return a.path < b.path
end)

local score = 0
for _, f in ipairs(findings) do
    counts[f.sev] = counts[f.sev] + 1
    score = score + SEV_WEIGHT[f.sev]
end
score = math.min(100, score)

local function riskLabel(s)
    if s >= 70 then return "CRITICAL" end
    if s >= 45 then return "HIGH" end
    if s >= 20 then return "MEDIUM" end
    return "LOW"
end

--══════════════════════════════════════════════════════════════════════════
-- 2 · relatorio (em ingles)
--══════════════════════════════════════════════════════════════════════════
local function buildReport()
    local L = {}
    local function w(s) L[#L + 1] = s end
    local bar = string.rep("=", 84)

    w(bar)
    w(" VOLUMASCAN — ROBLOX VULNERABILITY REPORT")
    w(bar)
    w((" Target      : %s  (PlaceId %s)"):format(game.Name, tostring(game.PlaceId)))
    w((" JobId       : %s"):format(tostring(game.JobId)))
    w((" Generated   : %s"):format(os.date("%Y-%m-%d %H:%M:%S")))
    w((" Mode        : %s"):format(LocalPlayer and "client / executor" or "studio edit mode"))
    w((" Risk score  : %d/100  [%s]"):format(score, riskLabel(score)))
    w((" Findings    : %d critical | %d high | %d medium | %d low  (total %d)"):format(
        counts.CRITICAL, counts.HIGH, counts.MEDIUM, counts.LOW, #findings))
    w((" Surface     : %d RemoteEvent | %d RemoteFunction | %d UnreliableRemoteEvent | %d scripts"):format(
        stats.re, stats.rf, stats.unr, stats.scripts))
    w((" Hidden      : %d remote(s) correctly kept inside server-only storage"):format(stats.hidden))
    w((" Armed       : %d endpoint(s) will receive payloads if you press ATTACK"):format(#remotes))
    w(bar)

    for _, sev in ipairs({ "CRITICAL", "HIGH", "MEDIUM", "LOW" }) do
        local group = {}
        for _, f in ipairs(findings) do
            if f.sev == sev then group[#group + 1] = f end
        end
        if #group > 0 then
            w("")
            w(("=== %s — %d finding(s) ==="):format(sev, #group))
            if sev == "CRITICAL" then
                w("Backdoors, leaked secrets and runtime loaders. These usually end the game on their own.")
            elseif sev == "HIGH" then
                w("Client-callable endpoints with privileged / economy semantics. Test these first.")
            end
            for i, f in ipairs(group) do
                if i > CONFIG.MAX_LIST then
                    w(("  ... +%d more %s finding(s) truncated"):format(#group - CONFIG.MAX_LIST, sev))
                    break
                end
                w("")
                w(("%03d  [%s] %s"):format(i, f.kind, f.path))
                w(("     why : %s"):format(f.why))
                w(("     fix : %s"):format(f.fix))
                w(("     test: %s"):format(f.armed and "WILL RECEIVE PAYLOADS ON ATTACK" or "report only"))
            end
        end
    end

    w("")
    w(bar)
    w(" NOTES")
    w(" * Generated client-side: the scanner sees what a client sees, so it proves exposure,")
    w("   not the absence of server validation. Everything flagged is an attack candidate.")
    w(" * Endpoints marked 'armed' only get the payload burst if you answer YES on the prompt.")
    w(" * Report file: VolumaScan_Report.txt  ·  Attack log: VolumaScan_AttackLog.txt")
    w(bar)
    return table.concat(L, "\n")
end

local reportText = buildReport()
local reportFile = "VolumaScan_Report.txt"
local attackFile = "VolumaScan_AttackLog.txt"

--══════════════════════════════════════════════════════════════════════════
-- 3 · ataque
--══════════════════════════════════════════════════════════════════════════
local function serialize(v)
    local t = type(v)
    if t == "string" then
        return '"' .. (v:gsub('"', '\\"')) .. '"'
    elseif t == "table" then
        local parts = {}
        for i = 1, #v do parts[#parts + 1] = serialize(v[i]) end
        return "{" .. table.concat(parts, ", ") .. "}"
    elseif t == "Instance" then
        return "<" .. v.ClassName .. ":" .. v.Name .. ">"
    end
    return tostring(v)
end

local function buildPlans(name)
    local low = string.lower(name)
    local plans = {}

    local function has(...)
        for _, k in ipairs({ ... }) do
            if string.find(low, k, 1, true) then return true end
        end
        return false
    end

    if has("coin", "cash", "money", "credit", "gem", "gold", "wallet", "balance", "currency", "dollar", "dinheiro") then
        plans[#plans + 1] = function() return { 1000000 } end
        plans[#plans + 1] = function() return { "add", 1000000 } end
        plans[#plans + 1] = function() return { "give", 1000000 } end
        plans[#plans + 1] = function() return { { amount = 1000000 } } end
    end
    if has("admin", "cmd", "command", "exec", "debug", "dev", "panel", "sudo") then
        plans[#plans + 1] = function() return { "help" } end
        plans[#plans + 1] = function() return { "give", LocalPlayer, 999999999 } end
        plans[#plans + 1] = function() return { "sethealth", 999999 } end
    end
    if has("buy", "purchase", "shop", "store", "redeem", "claim", "reward", "spin", "crate", "case", "chest", "box", "item") then
        plans[#plans + 1] = function() return { -1 } end
        plans[#plans + 1] = function() return { 0 } end
        plans[#plans + 1] = function() return { "buy", 999999, -1 } end
        plans[#plans + 1] = function() return { 999999 } end
    end
    if has("damage", "hit", "attack", "kill", "hurt") then
        plans[#plans + 1] = function() return { 999999 } end
        plans[#plans + 1] = function() return { "all", 999999 } end
    end
    if has("teleport", "tp", "warp", "speed", "jump", "walk") then
        plans[#plans + 1] = function() return { 1000000 } end
        plans[#plans + 1] = function() return { "all" } end
        plans[#plans + 1] = function() return { 500, 500, 500 } end
    end
    if has("save", "load", "data", "profile", "level", "rank", "xp", "exp") then
        plans[#plans + 1] = function() return { "level", 999999 } end
        plans[#plans + 1] = function() return { 1000000 } end
    end

    if #plans == 0 then
        plans[#plans + 1] = function() return {} end
        plans[#plans + 1] = function() return { 0 } end
        plans[#plans + 1] = function() return { -1 } end
        plans[#plans + 1] = function() return { 999999 } end
        plans[#plans + 1] = function() return { "test" } end
        plans[#plans + 1] = function() return { {} } end
        plans[#plans + 1] = function() return { workspace } end
    end

    while #plans > CONFIG.MAX_FUZZ do
        table.remove(plans)
    end
    return plans
end

-- leitura do estado local (pra ver o que o servidor aceitou)
local function snapshot()
    local t = {}
    if not LocalPlayer then return t end
    local ls = LocalPlayer:FindFirstChild("leaderstats")
    if ls then
        for _, v in ipairs(ls:GetChildren()) do
            if v:IsA("ValueBase") then
                t["leader." .. v.Name] = v.Value
            end
        end
    end
    local okA, attrs = pcall(function() return LocalPlayer:GetAttributes() end)
    if okA and type(attrs) == "table" then
        for k, v in pairs(attrs) do
            t["attr." .. tostring(k)] = v
        end
    end
    return t
end

local function diffState(before, after)
    local out = {}
    for k, v in pairs(after) do
        local old = before[k]
        if old == nil and (type(v) == "number" or type(v) == "string" or type(v) == "boolean") then
            out[#out + 1] = k .. ": (missing) -> " .. tostring(v)
        elseif old ~= v and type(v) ~= "table" and type(v) ~= "function" and type(v) ~= "userdata" then
            out[#out + 1] = k .. ": " .. tostring(old) .. " -> " .. tostring(v)
        end
    end
    return out
end

local function invokeWithTimeout(rf, args, seconds)
    local result, done = nil, false
    local co = coroutine.create(function()
        local ok, res = pcall(function() return rf:InvokeServer(table.unpack(args)) end)
        result = { ok = ok, res = res }
        done = true
    end)
    coroutine.resume(co)
    local deadline = os.clock() + (seconds or 2)
    while not done and os.clock() < deadline do
        WAIT(0.05)
    end
    if not done then
        return false, "timeout (no answer in " .. tostring(seconds or 2) .. "s)"
    end
    return result.ok, result.res
end

local function attackAll(onProgress)
    local lines = {}
    local function log(s) lines[#lines + 1] = s end

    log("=== VOLUMASCAN  ·  ATTACK LOG ===")
    log("target   : " .. game.Name .. "  (" .. tostring(game.PlaceId) .. ")")
    log("started  : " .. os.date("%Y-%m-%d %H:%M:%S"))
    log("endpoints: " .. #remotes)
    log("")

    local dispatched, leaks, changes = 0, 0, 0

    for i, r in ipairs(remotes) do
        local isFunc = r:IsA("RemoteFunction")
        log(("[%02d] %s  %s"):format(i, r.ClassName, pathOf(r)))

        local before = snapshot()

        for _, plan in ipairs(buildPlans(r.Name)) do
            local args = plan()
            local call = (isFunc and "InvokeServer" or "FireServer") .. "(" .. serialize(args) .. ")"

            if isFunc then
                local ok, res = invokeWithTimeout(r, args, 2)
                dispatched = dispatched + 1
                if ok then
                    log(("     %s -> returned %s"):format(call, serialize(res)))
                else
                    leaks = leaks + 1
                    log(("     %s -> SERVER ERROR: %s"):format(call, tostring(res)))
                end
            else
                pcall(function() r:FireServer(table.unpack(args)) end)
                dispatched = dispatched + 1
                log(("     %s -> sent"):format(call))
            end

            WAIT(CONFIG.DELAY)
        end

        WAIT(0.15)
        local d = diffState(before, snapshot())
        if #d > 0 then
            changes = changes + #d
            for _, txt in ipairs(d) do
                log("     !! LOCAL STATE CHANGED -> " .. txt)
            end
        end

        log("")
        if onProgress then onProgress(i, #remotes, r) end
    end

    log("finished : " .. os.date("%Y-%m-%d %H:%M:%S"))
    log(("payloads dispatched: %d | server errors leaked: %d | state changes: %d"):format(dispatched, leaks, changes))
    return table.concat(lines, "\n")
end

--══════════════════════════════════════════════════════════════════════════
-- 4 · interface: "Atacar ou não?"
--══════════════════════════════════════════════════════════════════════════
local function guiParent()
    local gethui = api("gethui")
    if gethui then
        local ok, h = pcall(gethui)
        if ok and h then return h end
    end
    local ok, cg = pcall(function() return game:GetService("CoreGui") end)
    if ok and cg then return cg end
    if LocalPlayer then
        local pg = LocalPlayer:FindFirstChild("PlayerGui")
        if pg then return pg end
    end
    return nil
end

local parent = guiParent()

if not parent then
    clipboard(reportText)
    local ok = writeTransfer(reportFile, reportText)
    print(reportText)
    print(ok and "[VolumaScan] report saved to the transfer folder."
        or "[VolumaScan] writefile unavailable — report copied to clipboard.")
else
    local gui = Instance.new("ScreenGui")
    gui.Name = "VolumaScan"
    gui.ResetOnSpawn = false
    gui.IgnoreGuiInset = true
    gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
    gui.DisplayOrder = 999
    gui.Parent = parent

    local frame = Instance.new("Frame")
    frame.Name = "Root"
    frame.AnchorPoint = Vector2.new(0.5, 0.5)
    frame.Position = UDim2.fromScale(0.5, 0.5)
    frame.Size = UDim2.fromOffset(640, 540)
    frame.BackgroundColor3 = Color3.fromRGB(13, 15, 21)
    frame.BorderSizePixel = 0
    frame.Parent = gui

    local corner = Instance.new("UICorner")
    corner.CornerRadius = UDim.new(0, 14)
    corner.Parent = frame

    local stroke = Instance.new("UIStroke")
    stroke.Color = Color3.fromRGB(45, 52, 72)
    stroke.Thickness = 1
    stroke.Parent = frame

    local scale = Instance.new("UIScale")
    scale.Parent = frame

    local cam = workspace.CurrentCamera
    local function refit()
        local vp = (cam and cam.ViewportSize) or Vector2.new(1280, 720)
        scale.Scale = math.min(1, (vp.X - 36) / 640, (vp.Y - 48) / 540)
    end
    refit()
    if cam then
        pcall(function()
            cam:GetPropertyChangedSignal("ViewportSize"):Connect(refit)
        end)
    end

    local title = Instance.new("TextLabel")
    title.Size = UDim2.new(1, -32, 0, 26)
    title.Position = UDim2.new(0, 16, 0, 14)
    title.BackgroundTransparency = 1
    title.Font = Enum.Font.GothamBold
    title.TextSize = 18
    title.TextColor3 = Color3.fromRGB(238, 242, 250)
    title.TextXAlignment = Enum.TextXAlignment.Left
    title.Text = "VOLUMASCAN"
    title.Parent = frame

    local sub = Instance.new("TextLabel")
    sub.Size = UDim2.new(1, -32, 0, 16)
    sub.Position = UDim2.new(0, 16, 0, 40)
    sub.BackgroundTransparency = 1
    sub.Font = Enum.Font.Gotham
    sub.TextSize = 12
    sub.TextColor3 = Color3.fromRGB(132, 145, 170)
    sub.TextXAlignment = Enum.TextXAlignment.Left
    sub.Text = ("relatório em inglês · risco %d/100 [%s] · %d endpoints expostos"):format(score, riskLabel(score), #remotes)
    sub.Parent = frame

    local scroll = Instance.new("ScrollingFrame")
    scroll.Size = UDim2.new(1, -32, 1, -210)
    scroll.Position = UDim2.new(0, 16, 0, 62)
    scroll.BackgroundColor3 = Color3.fromRGB(19, 22, 30)
    scroll.BorderSizePixel = 0
    scroll.ScrollBarThickness = 5
    scroll.ScrollBarImageColor3 = Color3.fromRGB(90, 100, 130)
    scroll.CanvasSize = UDim2.new(0, 0, 0, 0)
    scroll.AutomaticCanvasSize = Enum.AutomaticSize.Y
    scroll.Parent = frame

    local body = Instance.new("TextLabel")
    body.Size = UDim2.new(1, -16, 0, 0)
    body.Position = UDim2.new(0, 8, 0, 8)
    body.AutomaticSize = Enum.AutomaticSize.Y
    body.BackgroundTransparency = 1
    body.Font = Enum.Font.Code
    body.TextSize = 12
    body.TextWrapped = true
    body.TextXAlignment = Enum.TextXAlignment.Left
    body.TextYAlignment = Enum.TextYAlignment.Top
    body.TextColor3 = Color3.fromRGB(186, 200, 216)
    body.Text = reportText
    body.Parent = scroll

    local bottom = Instance.new("Frame")
    bottom.Size = UDim2.new(1, -32, 0, 132)
    bottom.Position = UDim2.new(0, 16, 1, -148)
    bottom.BackgroundTransparency = 1
    bottom.Parent = frame

    local q = Instance.new("TextLabel")
    q.Size = UDim2.new(1, 0, 0, 30)
    q.Position = UDim2.new(0, 0, 0, 0)
    q.BackgroundTransparency = 1
    q.Font = Enum.Font.GothamBold
    q.TextSize = 21
    q.TextColor3 = Color3.fromRGB(255, 255, 255)
    q.TextXAlignment = Enum.TextXAlignment.Left
    q.Text = "Atacar ou não?"
    q.Parent = bottom

    local status = Instance.new("TextLabel")
    status.Size = UDim2.new(1, 0, 0, 22)
    status.Position = UDim2.new(0, 0, 0, 100)
    status.BackgroundTransparency = 1
    status.Font = Enum.Font.Gotham
    status.TextSize = 13
    status.TextColor3 = Color3.fromRGB(140, 152, 174)
    status.TextXAlignment = Enum.TextXAlignment.Left
    status.Text = "NÃO salva o relatório e sai · SIM dispara os testes"
    status.Parent = bottom

    local function button(text, color, x, cb)
        local b = Instance.new("TextButton")
        b.Size = UDim2.new(0, 200, 0, 46)
        b.Position = UDim2.new(0, x, 0, 44)
        b.BackgroundColor3 = color
        b.AutoButtonColor = true
        b.BorderSizePixel = 0
        b.Font = Enum.Font.GothamBold
        b.TextSize = 16
        b.TextColor3 = Color3.fromRGB(255, 255, 255)
        b.Text = text
        b.Parent = bottom
        local c = Instance.new("UICorner")
        c.CornerRadius = UDim.new(0, 10)
        c.Parent = b
        b.MouseButton1Click:Connect(cb)
        return b
    end

    local done = false

    local function finish(text, col)
        status.Text = text
        status.TextColor3 = col
    end

    local function showClose()
        return button("FECHAR", Color3.fromRGB(48, 54, 70), 0, function()
            gui:Destroy()
        end)
    end

    local btnNo, btnYes

    btnNo = button("NÃO", Color3.fromRGB(48, 54, 70), 0, function()
        if done then return end
        done = true
        local ok = writeTransfer(reportFile, reportText)
        clipboard(reportText)
        if ok then
            finish("Relatório salvo na pasta de transferência: " .. reportFile, Color3.fromRGB(120, 226, 150))
        else
            finish("Sem escrita em arquivo aqui — relatório copiado pra área de transferência.", Color3.fromRGB(236, 190, 96))
        end
        WAIT(2.2)
        gui:Destroy()
    end)

    btnYes = button("SIM, ATACAR", Color3.fromRGB(206, 44, 66), 210, function()
        if done then return end
        done = true
        btnNo.Visible = false
        btnYes.Visible = false

        if not LocalPlayer then
            q.Text = "Sem LocalPlayer"
            q.TextColor3 = Color3.fromRGB(236, 190, 96)
            finish("Rode em Play Solo ou num executor pra ter um player e conseguir atacar os remotes.", Color3.fromRGB(236, 190, 96))
            showClose()
            return
        end

        q.Text = "Atacando..."
        q.TextColor3 = Color3.fromRGB(255, 88, 106)
        finish(("Disparando payloads em %d endpoint(s)..."):format(#remotes), Color3.fromRGB(190, 204, 226))
        WAIT(0.15)

        local logText = attackAll(function(i, n, r)
            status.Text = ("Atacando %d/%d — %s"):format(i, n, r.Name)
        end)

        writeTransfer(reportFile, reportText)
        local ok = writeTransfer(attackFile, logText)
        clipboard(logText)

        body.Text = logText
        scroll.CanvasPosition = Vector2.new(0, 0)

        q.Text = "Ataque concluído"
        q.TextColor3 = Color3.fromRGB(120, 226, 150)
        if ok then
            finish("Log salvo na pasta de transferência: " .. attackFile, Color3.fromRGB(120, 226, 150))
        else
            finish("Log copiado pra área de transferência (sem escrita em arquivo aqui).", Color3.fromRGB(236, 190, 96))
        end
        showClose()
    end)
end
