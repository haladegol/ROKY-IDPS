import os
import google.generativeai as genai
from dotenv import load_dotenv
load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
genai.configure(api_key=GEMINI_API_KEY)

try:
    system_instruction = (
        "You are ROKY, an elite, Tier-3 AI Cybersecurity Analyst defending a corporate network. "
        "Respond as a highly technical, precise, and authoritative cybersecurity professional."
    )
    
    # We will construct a rich prompt
    prompt = """
[SYSTEM TELEMETRY CONTEXT]
- Master Mode: Active (IPS Mode)
- Active Blocked IPs: 36 (e.g. 192.168.1.105, 10.0.0.4)
- Signatures active: 31,197
- Latest Uploaded File: Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv (Flows: 141,738, Anomalies: 70,137, Normal: 71,601)

[CONVERSATION HISTORY]
User: Tell me about the active blocks.
ROKY: Activating blocklist inspection... I have confirmed 36 IPs are currently blacklisted at the perimeter firewall due to malicious signature matches and anomalous lateral scan attempts.
User: What was the main attack category in the last analysis?

Please answer the user's latest query using the telemetry context provided above. Be extremely professional and direct.
"""
    model = genai.GenerativeModel('gemini-2.5-flash', system_instruction=system_instruction)
    response = model.generate_content(prompt)
    print("Success! Reply:")
    print(response.text)
except Exception as e:
    print(f"Error: {e}")
