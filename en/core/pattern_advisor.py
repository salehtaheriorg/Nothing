"""
core/pattern_advisor.py

From a training note (write-up/technique) that you entered in the dashboard,
suggests, with the help of the Gemini API, which new patterns/payloads/
fingerprints could be added to the relevant hunter.

⚠️ This only SUGGESTS -- it never modifies any code file automatically.
The output must be reviewed manually and (if approved) added by you to the
relevant file (e.g. hunters/secrets_hunter.py or
config/takeover_fingerprints.json). This is intentional: the note content is
input text (from the user or a copied write-up) and must not directly affect
the behavior of a security tool without human review -- even if a note
accidentally contains misleading or tampered text.
"""

from __future__ import annotations
import json

from core.llm_client import GeminiTextClient, DEFAULT_MODEL, strip_json_fences

ADVISOR_SYSTEM_PROMPT = """You are helping a security researcher extract
automatable patterns from a write-up/training note so that they can be added
to a vulnerability scanning tool.

Return only a single JSON array, with no extra explanation. Each item has this shape:
{"type": "regex" | "payload" | "fingerprint" | "param_name" | "note",
 "value": "...", "explanation": "why this suggestion helps this hunter"}

If the note contains no automatable pattern (for example, it is only a
conceptual explanation or a story, not a specific technical technique),
return an empty array. Do not give more than 8 suggestions. You only make
suggestions -- you never modify any file and nothing gets executed."""


def suggest_patterns(hunter: str, note_content: str, model: str = DEFAULT_MODEL) -> list[dict]:
    client = GeminiTextClient(model=model)
    raw = client.generate_text(
        system_prompt=ADVISOR_SYSTEM_PROMPT,
        user_content=f"Target hunter: {hunter}\n\nNote text:\n{note_content[:4000]}",
        max_output_tokens=1024,
    )
    try:
        suggestions = json.loads(strip_json_fences(raw))
        if not isinstance(suggestions, list):
            return []
        return suggestions[:8]
    except json.JSONDecodeError:
        return []
