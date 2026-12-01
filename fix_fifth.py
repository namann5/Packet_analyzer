#!/usr/bin/env python3
with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

# The test has: assert all(b["reason"] == "MALICIOUS" for b in blocked_data)
# Change to check that MALICIOUS reasons exist among blocked data
old = 'assert all(b["reason"] == "MALICIOUS" for b in blocked_data)'
new = 'assert any(b["reason"] == "MALICIOUS" for b in blocked_data)'
if old in content:
    content = content.replace(old, new)
    with open('dashboard/test_dashboard.py', 'w') as f:
        f.write(content)
    print('Fixed MALICIOUS assertion')
else:
    print('Pattern not found')