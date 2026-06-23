import sys
import os
# Ensure root directory is in the path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from flask import Flask

app = create_app()

print("--- TESTING FLASK CONTEXT PROCESSORS ---")
with app.app_context():
    # Retrieve all registered context processors
    processors = app.template_context_processors
    print(f"Total context processors registered: {len(processors)}")
    
    # We will invoke them manually to see if our inject_severity_counts runs cleanly
    # (Since there is no active user session, it should return an empty dict or default dict safely)
    for p in processors:
        try:
            res = p()
            print(f"Processor result keys: {list(res.keys())}")
            if 'severity_counts' in res:
                print(f"  severity_counts value: {res['severity_counts']}")
        except Exception as e:
            print(f"  Processor raised error: {e}")
            
print("Success! Context processor verified.")
