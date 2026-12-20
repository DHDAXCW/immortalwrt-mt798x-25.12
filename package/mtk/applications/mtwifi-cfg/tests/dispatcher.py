"""Run from mtwifi-cfg with python3 tests/dispatcher.py /path/to/ucode (with fs)."""
from pathlib import Path
import subprocess
import sys
import tempfile

config = Path("../../../network/config")
wireless = config / "wifi-scripts/files/lib/netifd"
ucode = Path(sys.argv[1]).resolve()

# Exercise the packaged dispatcher. Replace only system services, process
# creation, and the L1 command. Each simulated completion advances the queue.
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / "wifi").mkdir()
    (root / "wifi/utils.uc").write_text("export function find_phy() {}")
    (root / "ubus.uc").write_text("""
export const STATUS_INVALID_ARGUMENT = 2;
export const STATUS_NOT_FOUND = 4;
export function call(x) {}
export function publish(name,obj) {return obj;}
export function listener(name,fn) {}
""")
    (root / "uloop.uc").write_text("""
export function timer(ms,cb) {
    return {set:()=> {if (ms == 1) global.dispatch=cb;},cancel:()=>{}};
}
export function interval(ms,cb) { return { cancel:()=>{} }; }
""")
    (root / "utils.uc").write_bytes((config / "netifd/files/lib/netifd/utils.uc").read_bytes())
    (root / "wireless-device.uc").write_bytes((wireless / "wireless-device.uc").read_bytes())
    src = (wireless / "wireless.uc").read_text()
    assert src.count('"/sbin/l1util order"') == 1
    (root / "wireless.uc").write_text(src.replace('"/sbin/l1util order"', '"cat order.json"'))
    (root / "order.json").write_text("""
{"zzz":{"card":1,"slot":1},"bb":{"card":1,"slot":2},
 "aa":{"card":1,"slot":3},"other":{"card":2,"slot":1}}
""")
    (root / "test.uc").write_text("""
import { writefile } from "fs";
global.netifd = {
    main_path: ".", log:()=>{}, interface_get_enabled:()=>null, interface_get_bridge:()=>null,
    process: (p) => {
        assert(!global.job, "overlapping handlers");
        global.job=p;
        return {cancel:()=>{}};
    }
};
let w = loadfile("wireless.uc")();
let r = netifd.wireless;
r.handlers.mtwifi={script:"mtwifi.sh",device:{type:3, disabled:7}};
let data = {};
for (let name in ["aa","other","zzz","bb"])
    data[name]={".type":"wifi-device",type:"mtwifi"};
w.config_init({get_all:()=>data});
function step(action, status) {
    let p=global.job;
    assert(p && p.argv[2]+" "+p.argv[3] == action, "expected " + action);
    global.job=null;
    if (p.argv[2]=="setup" && !status)
        r.devices[p.argv[3]].notify({args:{command:0}});
    p.cb(status || 0);
    global.dispatch();
}
function run(actions) {
    for (let action in actions) step(action);
    assert(!global.job, "unexpected trailing operation");
}
function call(op, device) { r.obj[op].call({args:{device}}); }
w.config_start();
run(["setup zzz","setup bb","setup aa","setup other"]);
call("down");
call("up");
run(["teardown other","teardown aa","teardown bb","teardown zzz",
     "setup other","setup zzz","setup bb","setup aa"]);
print("ok - serialized quick restart in physical order\\n");

call("down","other");
run(["teardown other"]);
assert(r.devices.zzz.state=="up" && r.devices.aa.state=="up");
call("down");
step("teardown aa", 256);
assert(!global.job && r.devices.aa.teardown_failed);
call("down","aa");
run(["teardown aa","teardown bb","teardown zzz"]);
print("ok - isolated shutdown and secondary failure barrier with retry\\n");

call("up","zzz");
run(["setup zzz"]);
let dev = r.devices.zzz;
dev.handler_data = { old: { ifname: "ra0" } };
dev.procs = [ { pid: 3, exe: "example" } ];
call("reconf","zzz");
step("setup zzz", 75 << 8);
assert(!global.job && dev.state=="up" && dev.handler_data.old.ifname=="ra0");
assert(dev.retry_setup_failed && length(dev.procs)==1 && dev.procs[0].pid==3);
call("reconf","zzz");
run(["setup zzz"]);
assert(!dev.retry_setup_failed && dev.state=="up");
print("ok - untouched primary retains handler state and process tracking\\n");

call("reconf","zzz");
step("setup zzz", 256);
run(["teardown zzz","setup zzz"]);
print("ok - ordinary error still invokes cleanup and retry\\n");

// No sleeping for a sibling with changed AP/STA slots. The owner was
// already UP before reconf. Require a *new* UP and a clean exit.
call("up");
run(["setup bb","setup aa","setup other"]);
function payload() { return json(global.job.argv[4]); }
call("reconf","bb");
call("reconf","other");
step("setup bb",77 << 8);
assert(r.devices.bb.state=="up" && r.devices.bb.status().pending);
step("setup other");
assert(global.job.argv[3]=="zzz" && payload().mtwifi_waiters.bb);
assert(r.devices.bb.status().pending && r.devices.bb.wait_primary=="zzz");
step("setup zzz");
assert(payload().mtwifi_primary=="zzz");
run(["setup bb"]);
assert(!r.devices.bb.status().pending && !r.devices.bb.retry_setup_failed);
print("ok - live sibling yields to a fresh primary completion and another card runs\\n");

call("reconf","bb");
step("setup bb",77 << 8);
dev.notify({args:{command:4,data:{retry:0}}});
step("setup zzz",256);
run(["teardown zzz"]);
assert(r.devices.bb.status().pending && dev.state=="down");
call("up","zzz");
step("setup zzz");
assert(payload().mtwifi_primary=="zzz");
step("setup bb",77 << 8);
assert(!global.job && r.devices.bb.retry_setup_failed && !r.devices.bb.status().pending);
assert(r.devices.bb.state=="up");
print("ok - failed owner never releases a waiter and a mismatch cannot loop\\n");

call("reconf","bb");
step("setup bb",77 << 8);
call("down","bb");
run(["setup zzz","teardown bb"]);
assert(!r.devices.bb.status().pending && !r.devices.bb.autostart);
call("up","bb");
run(["setup bb"]);
print("ok - cancellation during a primary handoff never restarts a stopped peer\\n");

call("reconf","zzz");
step("setup zzz",78 << 8);
assert(!global.job && dev.state=="teardown" && dev.teardown_failed);
assert(dev.retry_setup_failed && !dev.status().up && !dev.status().pending);
call("up","zzz");
assert(payload().mtwifi_unwind);
step("teardown zzz",256);
assert(!global.job && dev.teardown_failed);
call("down");
step("teardown other");
step("teardown aa");
step("teardown bb");
assert(payload().mtwifi_unwind);
step("teardown zzz");
assert(!global.job && !dev.unwind_failed && dev.state=="down");
print("ok - incomplete unwind skips generic teardown and remains guarded on retry\\n");

call("up");
run(["setup zzz","setup bb","setup aa","setup other"]);
call("reconf","zzz");
call("down","zzz");
step("setup zzz",78 << 8);
assert(!global.job && dev.teardown_failed && !dev.autostart);
call("down");
run(["teardown other","teardown aa","teardown bb","teardown zzz"]);
print("ok - cancellation cannot override failed rollback protection\\n");

// Removed devices must retain their physical order until cleanup finishes.
call("up");
run(["setup zzz","setup bb","setup aa","setup other"]);
w.config_init({get_all:()=>({})});
step("teardown other");
step("teardown aa", 256);
assert(!global.job && r.devices.aa.teardown_failed);
call("down","aa");
run(["teardown aa","teardown bb","teardown zzz"]);
assert(!length(r.devices));
print("ok - deletion retains dependencies during pending cleanup\\n");

w.config_init({get_all:()=>data});
w.config_start();
r.devices.zzz.notify({args:{command:4,data:{retry:0}}});
step("setup zzz", 76 << 8);
run(["teardown zzz","setup other"]);
assert(r.devices.bb.state=="down" && r.devices.aa.deferred);
assert(r.devices.zzz.retry_setup_failed);
call("down","zzz");
call("up","zzz");
run(["setup zzz","setup bb","setup aa"]);
print("ok - failed primary defers only its own siblings until hotplug retry\\n");

call("down");
run(["teardown other","teardown aa","teardown bb","teardown zzz"]);
w.config_init({get_all:()=>({})});
writefile("order.json","invalid");
w.config_init({get_all:()=>data});
w.config_start();
run(["setup aa","setup other","setup zzz","setup bb"]);
print("ok - unavailable order preserves original handler order\\n");
""")
    subprocess.run([ucode, "-L", ".", "-L", ucode.parent, "test.uc"], cwd=root, check=True)
