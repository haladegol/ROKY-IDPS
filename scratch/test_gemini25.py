import os
import google.generativeai as genai
from dotenv import load_dotenv
load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
genai.configure(api_key=GEMINI_API_KEY)

try:
    system_instruction = (
        "You are ROKY (Hierarchical Anomaly Detection & Elimination System), an elite, "
        "Tier-3 AI Cybersecurity Analyst defending a corporate network. "
        "Respond to the user as a highly technical, precise, and authoritative cybersecurity professional. "
        "Keep responses concise, actionable, and formatted cleanly using markdown (bullet points, bold text). "
        "Use technical cyber terminology like 'telemetry', 'vectors', 'mitigation', 'payloads', 'heuristics', etc. "
        "If they ask non-cybersecurity questions, refuse to answer, stating it is outside your operational parameters."
    )
    # Note: Use 'gemini-2.5-flash' (or model name from list without 'models/' prefix depending on how it wants it, or 'models/gemini-2.5-flash')
    model = genai.GenerativeModel('gemini-2.5-flash', system_instruction=system_instruction)
    response = model.generate_content("Hello! What is our status and what should we do?")
    print("Success with gemini-2.5-flash! Reply:")
    print(response.text)
except Exception as e:
    print(f"Error with gemini-2.5-flash: {e}")
