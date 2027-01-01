import os
from dotenv import load_dotenv

load_dotenv()

api_key = os.getenv("LLM_API_KEY")
base_url = os.getenv("LLM_BASE_URL")
model = os.getenv("LLM_MODEL")

print("API Key:", "Configured" if api_key else "Missing")
print("Base URL:", base_url)
print("Model:", model)