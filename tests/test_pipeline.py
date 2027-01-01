import json
import types
from pathlib import Path

import redact
import retrieve
import review
import scanner

def test_redact_text_masks_secrets():
    raw = "api_key=sk-live_9876543210abcdef password=SuperSecret123"
    cleaned = redact.redact_text(raw)

    assert "sk-live_9876543210abcdef" not in cleaned
    assert "SuperSecret123" not in cleaned
    assert "[REDACTED_KEY]" in cleaned
    assert "[REDACTED]" in cleaned


def test_retrieve_matches_sql_and_key_docs(tmp_path):
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "owasp.md").write_text(
        "Never commit API keys or secrets.\n\nUse parameterized SQL queries.",
        encoding="utf-8",
    )
    (docs_dir / "git_rules.md").write_text(
        "Keep pull requests small and review AI output.",
        encoding="utf-8",
    )

    diff = "query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\napi_key = \"sk-live_9876543210abcdef\""
    hits = retrieve.retrieve(diff, docs_dir=str(docs_dir), top_k=2)

    assert len(hits) >= 1
    assert hits[0][0] == "owasp.md"


def test_review_input_redacts_before_llm_and_handles_invalid_json(monkeypatch, tmp_path):
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "owasp.md").write_text(
        "Never commit API keys. Use parameterized SQL queries.",
        encoding="utf-8",
    )

    seen_prompts: list[str] = []

    def fake_call_llm(prompt: str) -> str:
        seen_prompts.append(prompt)
        return "not-json-at-all"

    monkeypatch.setattr(review, "call_llm", fake_call_llm)

    raw_diff = "api_key = \"sk-live_9876543210abcdef\"\nSELECT * FROM users"
    result = review.review_input(raw_diff, docs_dir=str(docs_dir))

    assert len(seen_prompts) == 1
    assert "sk-live_9876543210abcdef" not in seen_prompts[0]
    assert "[REDACTED_KEY]" in seen_prompts[0]
    assert result["severity"] == "unknown"
    assert result["citations"] == ["owasp.md"]



def test_review_input_includes_mocked_scanner_findings(monkeypatch, tmp_path):
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "owasp.md").write_text(
        "Use parameterized SQL queries.",
        encoding="utf-8",
    )

    monkeypatch.setattr(scanner.shutil, "which", lambda name: f"/fake/bin/{name}")

    bandit_json = json.dumps(
        {
            "results": [
                {
                    "issue_severity": "HIGH",
                    "test_id": "B608",
                    "filename": "app.py",
                    "line_number": 12,
                    "issue_text": "Possible SQL injection vector.",
                }
            ]
        }
    )
    audit_json = json.dumps({"dependencies": []})

    def fake_run(cmd, cwd, capture_output, text, timeout, check):
        binary = Path(cmd[0]).name
        stdout = bandit_json if binary == "bandit" else audit_json
        return types.SimpleNamespace(returncode=1, stdout=stdout, stderr="")

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    monkeypatch.setattr(
        review,
        "call_llm",
        lambda prompt: json.dumps(
            {
                "summary": "SQL injection confirmed.",
                "severity": "high",
                "owasp_tags": ["A03:2021-Injection"],
                "citations": [],
                "suggested_tests": ["Test parameterized query."],
            }
        ),
    )

    result = review.review_input(
        "SELECT * FROM users",
        docs_dir=str(docs_dir),
        scan_dir=str(tmp_path),
    )

    assert len(result["scanner_findings"]) == 1
    assert result["scanner_findings"][0]["id"] == "B608"
    assert result["citations"] == ["owasp.md"]