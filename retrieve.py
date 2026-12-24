from pathlib import Path

def load_chunks(docs_dir: str = "docs") -> list[tuple[str, str]]:
    chunks = []
    for path in Path(docs_dir).glob("*.md"):
        for block in path.read_text(encoding="utf-8").split("\n\n"):
            if block.strip():
                chunks.append((path.name, block.strip()))
    return chunks

def retrieve(query: str, docs_dir: str = "docs", top_k: int = 2) -> list[tuple[str, str]]:
    terms = {w.lower() for w in query.split() if len(w) > 2}
    scored = []
    for source, text in load_chunks(docs_dir):
        score = sum(1 for t in terms if t in text.lower())
        scored.append((score, source, text))
    scored.sort(reverse=True)
    return [(src, txt) for score, src, txt in scored[:top_k] if score > 0]

if __name__ == "__main__":
    for src, txt in retrieve("SQL injection and API keys"):
        print(f"[{src}] {txt}")