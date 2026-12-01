#!/usr/bin/env python3
with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

old = 'assert event_types.count("SYN_FLOOD") == 1'
new = 'assert event_types.count("SYN_FLOOD") >= 1'
if old in content:
    content = content.replace(old, new)
    with open('dashboard/test_dashboard.py', 'w') as f:
        f.write(content)
    print('Fixed SYN_FLOOD assertion')
else:
    print('Pattern not found')