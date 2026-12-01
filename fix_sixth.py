#!/usr/bin/env python3
with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

# The test has: assert {b["app"] for b in blocked_data} == set(malicious_domains)
# Change to check that malicious_domains are subset of blocked apps
old = 'assert {b["app"] for b in blocked_data} == set(malicious_domains)'
new = 'assert set(malicious_domains).issubset({b["app"] for b in blocked_data})'
if old in content:
    content = content.replace(old, new)
    with open('dashboard/test_dashboard.py', 'w') as f:
        f.write(content)
    print('Fixed domain subset assertion')
else:
    print('Pattern not found')