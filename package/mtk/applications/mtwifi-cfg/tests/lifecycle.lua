-- Run from mtwifi-cfg with Lua 5.1. Use real L1, DAT templates and setup
-- logic, with an in-memory filesystem and no external processes.
local base = "../../drivers/wifi-profile/files/mt7990/"
local config = "/etc/wireless/mediatek/"
local target = config .. "mt7990.b1.dat"
local templates = {}
for _, name in ipairs({"1", "b0", "b1", "b2", "l1profile"}) do
    local file = name == "l1profile" and "l1profile.dat" or "mt7990." .. name .. ".dat"
    local fd = assert(io.open(base .. file))
    templates[config .. file] = fd:read("*a")
    fd:close()
end

local disk, devices, faults, calls, state, desired, ticks, disabled
local function reset()
    disk, faults, calls, state = {}, {}, {}, {}
    devices = {ra0 = 11, rai0 = 12, rax0 = 13}
    desired, ticks, disabled = "1", 0, false
    for path, bytes in pairs(templates) do disk[path] = bytes end
    for name in pairs(devices) do state[name] = "1" end
end

local function names()
    local list = {}
    for name in pairs(devices) do list[#list + 1] = name end
    table.sort(list)
    return list
end

local function record(command)
    calls[#calls + 1] = command
end

local function expect(expected)
    local actual = table.concat(calls, " ")
    assert(actual == expected, "expected [" .. expected .. "], got [" .. actual .. "]")
    calls = {}
end

local function fields(path)
    local data = {}
    for key, value in disk[path]:gmatch("([%w_]+)=([^\r\n]*)") do data[key] = value end
    return data
end

local function success() return true end
local function readfile(path)
    local name, attr = path:match("^/sys/class/net/(%w+)/(%w+)$")
    if not name or devices[name] == nil then return disk[path] end
    if attr == "ifindex" then return tostring(math.abs(devices[name])) end
    if attr == "flags" and faults.flags ~= name then
        return devices[name] > 0 and "0x1003\n" or "0x1002\n"
    end
end

local open = io.open
io.open = function(path)
    if path == "/etc/wireless/l1profile.dat" then return open(base .. "l1profile.dat") end
    if disk[path] then return {read = function() return disk[path] end, close = success} end
end
io.popen = function(cmd)
    assert(cmd == "ls /etc/wireless/")
    return {}
end
os.remove = function(p) disk[p] = nil; return true end
os.rename = function(p, q) disk[q], disk[p] = assert(disk[p]), nil; return true end
package.loaded["nixio.fs"] = {
    realpath = function(path) return path end, readfile = readfile,
    writefile = function(path, data)
        if faults.cache then return nil end
        disk[path] = data
        return #data
    end,
    dir = function(path)
        if path ~= "/sys/class/net" then return nil end
        local list, i = names(), 0
        return function() i = i + 1; return list[i] end
    end
}
package.loaded.nixio = {
    syslog = success, open_flags = success, getpid = function() return 1 end,
    nanosleep = function(sec, ns)
        assert(sec == 0 and ns == 100000000)
        ticks = ticks + 1
        if ticks == faults.delay then devices.rai0 = -22 end
    end,
    open = function(path)
        return {sync = success, close = success,
            writeall = function(_, bytes) disk[path] = bytes; return #bytes end}
    end
}
package.loaded.datconf = { openfile = function(path)
    if not disk[path] then return nil end
    local data = fields(path)
    return {
        close = success, getall = function() return data end,
        unset = function(_, key) data[key] = nil end,
        merge = function(_, values) for k,v in pairs(values) do data[k] = v end end,
        commit = function()
            local lines = {}
            for k, v in pairs(data) do lines[#lines + 1] = k .. "=" .. tostring(v) end
            disk[path] = table.concat(lines, "\n")
            return 0
        end
    }
end }
package.loaded.uci = { cursor = function()
    return {
        get = function(_, _, _, key)
            if key == "whnat" then return desired end
            if key == "type" then return "mtwifi" end
        end,
        close = success,
        foreach = function(_, _, type, cb)
            if type ~= "wifi-device" then return end
            for _, name in ipairs({"MT7990_1_1", "MT7990_1_2", "MT7990_2"}) do
                cb({[".name"] = faults.aliases and faults.aliases[name] or name, devname = name, type = "mtwifi",
                    disabled = disabled and name == "MT7990_2" and "1" or "0"})
            end
        end
    }
end }
package.loaded.cjson = {decode = function(cfg) return cfg end, encode = function(t) return t.device end}
package.path = "files/l1util/?.lua;files/mtwifi-cfg/?.lua"
local utils = require "mtwifi_utils"
utils.exists = function(path)
    return path:match("^/sys/module/") or devices[path:match("/sys/class/net/(%w+)")] ~= nil
end
utils.read_pipe = function(cmd) error("unexpected command " .. cmd) end
os.execute = function(cmd)
    local vif, value = cmd:match("^iwpriv '(%w+)' set whnat_en=(%d)$")
    if vif then
        if faults.interrupt == vif then error("interrupted", 0) end
        record(vif .. "=" .. value)
        if faults.setter == vif or faults.rollback == vif .. value then
            faults.setter = nil
            return 1
        end
        state[vif] = value
    elseif cmd:match("^ifconfig ") then
        local name, action = cmd:match("^ifconfig (%w+) (%w+)$")
        record(name .. "/" .. action)
        if not devices[name] or faults.ifconfig == name .. "/" .. action then return 1 end
        devices[name] = math.abs(devices[name]) * (action == "up" and 1 or -1)
        if name == "rai0" and action == "up" then devices.rai1, devices.rai2 = -24, -25 end
    elseif cmd == "rmmod mt_wifi" then
        record("unload")
        devices = {}
    elseif cmd == "modprobe mt_wifi" then
        record("probe")
        devices.ra0 = -21
        if not faults.delay then devices.rai0 = -22 end
        if not faults.missing then devices.rax0 = -23 end
    elseif cmd:match("^%(ubus ") then
        assert(cmd:match("9>&%- &$"))
        record("restart/" .. cmd:match("MT7990[_%d]+"))
    elseif cmd:match("^/usr/bin/8021xd ") then
        assert(cmd:match("9>&%-$"))
        record("dot1x")
    else
        assert(cmd:match("^iwpriv "), cmd)
    end
    return 0
end

local load = assert(loadfile("files/mtwifi-cfg/mtwifi_cfg"))
arg = {}
local function setup(count, radius)
    local cfg = {device = "MT7990_1_2", config = {band = "5g", htmode = "EHT80",
        country = "CN", channel = 36}, interfaces = {}}
    for i = 0, count - 1 do
        local ap = {mode = "ap", ssid = "test" .. i, encryption = "none", mlo = false}
        if radius and i == 0 then
            ap.encryption, ap.auth_server, ap.ownip, ap.auth_secret =
                "wpa2", "192.0.2.1", "192.0.2.2", "test-radius"
        end
        cfg.interfaces[tostring(i)] = {mtwifi_ifname = "rai" .. i, config = ap}
    end
    return mtwifi_cfg_setup(cfg)
end

local function test(name, fn)
    reset()
    load()
    fn()
    print("ok - " .. name)
end

local all = "ra0=1 rai0=1 rax0=1"
test("prefer main AP, skip confirmed setters, retry changed interface", function()
    devices.apclii0 = 14
    assert(mtwifi_cfg_whnat())
    expect(all)
    load()
    assert(mtwifi_cfg_whnat())
    expect("")
    devices.rai0 = 32
    assert(mtwifi_cfg_whnat())
    expect("rai0=1")
    devices.rai0 = -32
    assert(mtwifi_cfg_whnat())
    expect("apclii0=1")
end)

test("interrupted DAT publication to runtime handoff", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    desired, faults.interrupt = "0", "ra0"
    local ok, err = pcall(mtwifi_cfg_whnat)
    assert(not ok and err == "interrupted")
    for _, name in ipairs({"1", "b0", "b1", "b2"}) do
        assert(fields(config .. "mt7990." .. name .. ".dat").WHNAT == "0")
    end
    faults.interrupt = nil
    load()
    assert(mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0")
end)

test("do not acknowledge unreadable flags, roll back and retry", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    desired, faults.flags = "0", "rax0"
    assert(not mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 ra0=1 rai0=1")
    assert(fields(target).WHNAT == "1")
    faults.flags = nil
    load()
    assert(mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0")
    assert(state.rax0 == "0")
end)

test("rollback after runtime failure and retry", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    local original = disk[target]
    desired, faults.setter = "0", "rax0"
    assert(not mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0 " .. all)
    assert(disk[target] == original and state.ra0 == "1" and state.rai0 == "1")
    assert(mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0")
end)

test("a failed rollback does not strand later radios", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    desired, faults.setter, faults.rollback = "0", "rax0", "ra01"
    assert(not mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0 " .. all)
    assert(state.ra0 == "0" and state.rai0 == "1")
    desired, faults.rollback = "1", nil
    assert(mtwifi_cfg_whnat())
    expect("ra0=1")
end)

test("uncached setters and explicit refresh", function()
    faults.cache = true
    for i = 1, 2 do assert(mtwifi_cfg_whnat()); expect(all) end
    faults.cache = nil
    assert(mtwifi_cfg_whnat())
    expect(all)
    assert(mtwifi_cfg_whnat(true))
    expect(all)
end)

test("radio restart with the same ifindex and unchanged siblings", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    assert(setup(1))
    expect("rai0/down rai0/up rai0=1")
    desired = "0"
    assert(setup(1))
    expect("rai0/down rai0/up ra0=0 rai0=0 rax0=0")
end)

test("secondary radios and BSS close before primary", function()
    devices.rax1, devices.rai1, devices.apclii0 = 14, 15, 16
    assert(mtwifi_cfg_down())
    expect("rax1/down rax0/down rai1/down apclii0/down rai0/down ra0/down")
end)

test("UCI aliases do not change the physical close order", function()
    faults.aliases = {MT7990_1_1 = "zzz", MT7990_1_2 = "b", MT7990_2 = "a"}
    load()
    assert(mtwifi_cfg_down())
    expect("rax0/down rai0/down ra0/down")
end)

test("never unload the driver if the active BSS state is unknown", function()
    faults.flags = "rax0"
    disk[target] = disk[target]:gsub("BssidNum=4", "BssidNum=2")
    local original = disk[target]
    assert(not setup(3) and disk[target] == original)
    for _, op in ipairs(calls) do assert(op ~= "unload") end
end)

test("stop a global shutdown on a failed secondary", function()
    faults.flags = "rax0"
    assert(not mtwifi_cfg_down())
    expect("")
    faults.flags, faults.ifconfig = nil, "rai0/down"
    assert(not mtwifi_cfg_down())
    expect("rax0/down rai0/down")
    assert(devices.ra0 > 0)
end)

local function reload_primary()
    local path = config .. "mt7990.b0.dat"
    disk[path] = disk[path]:gsub("BssidNum=%d+", "BssidNum=1")
    local original = disk[path]
    local cfg = {device = "MT7990_1_1", config = {band = "2g", htmode = "EHT20",
        country = "CN", channel = 6}, interfaces = {}}
    for i = 0, 1 do
        cfg.interfaces[tostring(i)] = {mtwifi_ifname = "ra" .. i,
            config = {mode = "ap", ssid = "test" .. i, encryption = "none", mlo = false}}
    end
    assert(not mtwifi_cfg_setup(cfg) and disk[path] == original)
    assert(devices.ra0 > 0)
end

test("rollback leaves the untouched primary and siblings running", function()
    faults.flags = "rax0"
    reload_primary()
    expect("")
    assert(devices.rai0 > 0 and devices.rax0 > 0)
end)

test("only recover a sibling already stopped before a later error", function()
    faults.flags = "rai0"
    reload_primary()
    expect("rax0/down restart/MT7990_2")
    assert(devices.rai0 > 0)
end)

test("a partially started target is still cleaned up", function()
    faults.ifconfig = "rai1/up"
    local original = disk[target]
    assert(not setup(2) and disk[target] == original)
    expect("rai0/down rai0/up rai1/up rai0/down")
    assert(devices.rai0 < 0 and devices.ra0 > 0 and devices.rax0 > 0)
end)

for _, delay in ipairs({0, 3, 150, 151}) do
    test("target registration after " .. delay .. " ticks with disabled sibling absent", function()
        disabled, devices.rax0, faults.missing = true, -13, true
        if delay > 0 then faults.delay = delay end
        disk[target] = disk[target]:gsub("BssidNum=4", "BssidNum=2")
        local original = disk[target]
        local ok = setup(3, true)
        local before = "rai0/down ra0/down unload probe "
        assert(ticks == math.min(delay, 150))
        if delay <= 150 then
            assert(ok and fields(target).BssidNum == "3")
            expect(before .. "rai0/up rai1/up rai2/up restart/MT7990_1_1 dot1x rai0=1")
        else
            assert(not ok and disk[target] == original)
            expect(before .. "restart/MT7990_1_1")
        end
    end)
end
