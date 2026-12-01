with open('dashboard/test_dashboard.py', 'r') as f:
    lines = f.readlines()
for i in range(1338, min(1355, len(lines))):
    print(f'{i+1}: {repr(lines[i])}')