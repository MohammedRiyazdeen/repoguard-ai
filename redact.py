import re

PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9_-]{10,}"), "[REDACTED_KEY]"),
    (re.compile(r"(?i)(password|token|secret)\s*=\s*\S+"), r"\1=[REDACTED]"),
]

def redact_text(text: str) -> str:
    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text

if __name__ == "__main__":
    sample = "api_key=sk-live_9876543210abcdef password=my_secret_value"
    print(redact_text(sample))