import re
import os

DASHBOARD_FILE = r"C:\Users\asus\Downloads\roky2\routes\dashboard.py"

with open(DASHBOARD_FILE, 'r', encoding='utf-8') as f:
    content = f.read()

# Replace json.dumps(latest_results) with a safe serialization function
# First, let's inject a safe_dumps function at the top
SAFE_DUMPS = """
def safe_serialize(obj):
    import numpy as np
    if isinstance(obj, (np.int_, np.intc, np.intp, np.int8,
                        np.int16, np.int32, np.int64, np.uint8,
                        np.uint16, np.uint32, np.uint64)):
        return int(obj)
    elif isinstance(obj, (np.float_, np.float16, np.float32, np.float64)):
        return float(obj)
    elif isinstance(obj, np.ndarray):
        return obj.tolist()
    return str(obj)
"""

if "def safe_serialize" not in content:
    content = content.replace("from flask import Blueprint", "from flask import Blueprint\n" + SAFE_DUMPS)

# Now find where it saves file_stats and replace the dumps
# There are two places: one for IPs, one for file_stats
content = content.replace(
    "latest_session.results_json = json.dumps(latest_results, default=str)",
    "latest_session.results_json = json.dumps(latest_results, default=safe_serialize)"
)

content = content.replace(
    "latest_session.results_json = json.dumps(latest_results)",
    "latest_session.results_json = json.dumps(latest_results, default=safe_serialize)"
)

with open(DASHBOARD_FILE, 'w', encoding='utf-8') as f:
    f.write(content)

print("Patched dashboard.py serialization!")
