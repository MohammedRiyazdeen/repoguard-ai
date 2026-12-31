import re
from pathlib import Path

ALIASES = {
    "sql": {"query", "injection", "parameterized", "database"},
    "select": {"sql", "query", "injection"},
    "api_key": {"key", "secret", "credential", "env"},
    "apikey": {"key", "secret", "credential", "env"},
    "secret": {"key", "token", "credential", "env"},
    "password": {"credential", "auth", "secret"},
    "jwt": {"auth", "token", "session"},
}

TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> set[str]:
    # Split camelCase and snake_case before extracting alphanumeric tokens.
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    expanded = expanded.replace("_", " ").replace("-", " ").lower()
    tokens = {tok for tok in TOKEN_RE.findall(expanded) if len(tok) > 2}

    with_aliases = set(tokens)
    for tok in list(tokens):
        with_aliases.update(ALIASES.get(tok, ()))
    return with_aliases


def load_chunks(docs_dir: str = "docs") -> list[tuple[str, str]]:
    root = Path(docs_dir)
    if not root.exists():
        return []

    chunks: list[tuple[str, str]] = []
    for path in sorted(root.glob("*.md")):
        content = path.read_text(encoding="utf-8")
        for block in re.split(r"\n\s*\n", content):
            cleaned = block.strip()
            if cleaned:
                chunks.append((path.name, cleaned))
    return chunks


def retrieve(
    query: str,
    docs_dir: str = "docs",
    top_k: int = 2,
) -> list[tuple[str, str]]:
    query_tokens = _tokenize(query)
    if not query_tokens:
        return []

    scored: list[tuple[int, str, str]] = []
    seen: set[tuple[str, str]] = set()

    for source, text in load_chunks(docs_dir):
        key = (source, text)
        if key in seen:
            continue
        seen.add(key)

        doc_tokens = _tokenize(text)
        overlap = len(query_tokens & doc_tokens)
        if overlap > 0:
            scored.append((overlap, source, text))

    scored.sort(key=lambda item: (-item[0], item[1], item[2]))
    return [(src, txt) for _, src, txt in scored[:top_k]]


if __name__ == "__main__":
    sample = "query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\napi_key = \"sk-live_9876543210abcdef\""
    for src, txt in retrieve(sample):
        print(f"[{src}] {txt}")