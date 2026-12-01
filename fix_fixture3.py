#!/usr/bin/env python3
with open('dashboard/test_dashboard.py', 'r') as f:
    content = f.read()

# Remove the os.remove(db_path) lines from the fixture
old = """    state.connections.clear()
    state.events.clear()
    # Reset SQLite database to ensure clean state between tests
    import dashboard.db_manager as db_manager
    conn = db_manager.get_db_connection()
    conn.close()
    import os
    db_path = os.path.join(os.path.dirname(__file__), "..", "data", "dpi.db")
    if os.path.exists(db_path):
        os.remove(db_path)"""

new = """    state.connections.clear()
    state.events.clear()"""

if old in content:
    content = content.replace(old, new)
    with open('dashboard/test_dashboard.py', 'w') as f:
        f.write(content)
    print("Fixed - removed os.remove from fixture")
else:
    print("Could not find pattern to replace")
    # Debug: show what's around the fixture
    idx = content.find('state.connections.clear()')
    if idx >= 0:
        print("Found state.connections.clear() at index", idx)
        print("Context:", repr(content[idx:idx+150]))