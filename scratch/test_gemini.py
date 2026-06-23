import os
from dotenv import load_dotenv
load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
print(f"Key exists: {bool(GEMINI_API_KEY)}")
if GEMINI_API_KEY:
    print(f"Key starts with: {GEMINI_API_KEY[:10]}...")

try:
    import google.generativeai as genai
    genai.configure(api_key=GEMINI_API_KEY)
    model = genai.GenerativeModel('gemini-1.5-flash')
    response = model.generate_content("Hello, write a 1-sentence test reply.")
    print("Success! Reply:")
    print(response.text)
except Exception as e:
    print(f"Error: {e}")
