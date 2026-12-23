# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
from runpy import run_path

profile = run_path(str(Path(__file__).resolve().parents[5]/'scripts/mtk-xray/sqm-profile.py'))['profile']
text = profile('pppoe-wan', 100000, 40000)
for entry in ("enabled '0'", "download '95000'", "upload '38000'", "qdisc 'cake'", "no-ack-filter"):
    assert entry in text
for values in [('lo', 40000, 40000), ('br-lan', 100, 100), ("wan'\n", 100, 100),
               ('ifb0', 40000, 40000), ('wan', 0, 40000), ('wan', 40000, 1),
               ('wan', 40000, 40000, 100)]:
    try:
        profile(*values)
    except ValueError:
        continue
    raise AssertionError(values)
print('PASS SQM disabled by default, direction, device and rate checks')
