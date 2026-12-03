"""
core/llm_client.py

Thin wrapper over the Gemini API (the google-genai package, Google's official
SDK), used by all three parts of the system that need an LLM for text/JSON:
Overseer.plan_next_steps, pattern_advisor.suggest_patterns, and
TemplateForgeHunter._generate_templates. These three files used to each build
an Anthropic client directly; now they all go through this one wrapper so
that the provider (currently: Gemini Flash) is defined in a single file.

Why Gemini Flash: the free tier (via Google AI Studio, no credit card) has a
generous rate limit and is entirely sufficient for these three uses (short
JSON suggestions, not a coding agent).

⚠️ About model selection: we deliberately do not use a "-latest" alias (such
as gemini-flash-latest). According to Google's own documentation, such an
alias can point to a stable or experimental version and is silently
hot-swapped with every new release; in practice, multiple reports of
unexpected 404 errors after the model behind such an alias changed have also
been filed (e.g. issue #6010 of the google/adk-python project). For a
security tool that planning/Template Forge rely on, silent/unpredictable
failure is not acceptable. Instead, we pin a specific stable/GA model ID
(below). If Google later retires that ID, per their own policy they announce
it beforehand -- rather than it being silently swapped behind another name.
To change the model (e.g. after a new release, or if this ID is retired),
just set the GEMINI_MODEL environment variable; no code change is needed.

The API key must be set in the GEMINI_API_KEY (or GOOGLE_API_KEY)
environment variable; that is also what the google-genai SDK itself looks
for by default. As before, the dashboard and the CLI can set this variable
from config/api_keys.json (the former anthropic_api_key key is now
gemini_api_key).

Important security note: this wrapper has no execution authority -- it only
returns text. All three callers (Overseer/PatternAdvisor/TemplateForgeHunter)
parse and validate the output themselves (JSON schema, ScopeGuard, or
validate_template) before it has any effect on the system. This wrapper
deliberately has no tool/function calling or subprocess execution.
"""

from __future__ import annotations
import os
import random
import time


# gemini-3.7-flash is a specific, pinned model ID (not an alias) -- per
# Google's documentation, it was released as stable/GA on August 13, 2026
# and is also available through Google AI Studio with a free daily quota
# (free for prototyping/testing, not necessarily for high production
# volume). If a newer model comes out later or this ID is retired, rather
# than changing this constant, it is preferable to set the GEMINI_MODEL
# environment variable (read just below) -- this way the system's behavior
# is explicit and traceable, not an alias that is silently swapped.
DEFAULT_MODEL = os.environ.get("GEMINI_MODEL") or "gemini-3.7-flash"


class GeminiTextClient:
    """A very simple wrapper: give it a system prompt + user content and get
    the model's raw response text. The caller itself is responsible for
    parsing the JSON and validating the output -- this class makes no
    assumption about the structure of the response."""

    def __init__(self, model: str = DEFAULT_MODEL, api_key: str | None = None):
        self.model = model
        resolved_key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        try:
            from google import genai
            self._client = genai.Client(api_key=resolved_key)
        except (ImportError, ModuleNotFoundError) as exc:
            raise RuntimeError(
                "google-genai is not installed. Install requirements.txt before using Gemini-backed features."
            ) from exc

    def generate_text(self, system_prompt: str, user_content: str, max_output_tokens: int = 1024) -> str:
        # Small bounded retry for transient provider failures such as 429/503.
        # Never retry parsing errors or arbitrary exceptions indefinitely.
        last_error = None
        for attempt in range(3):
            try:
                from google.genai import types
                response = self._client.models.generate_content(
                    model=self.model,
                    contents=user_content,
                    config=types.GenerateContentConfig(
                        system_instruction=system_prompt,
                        max_output_tokens=max_output_tokens,
                    ),
                )
                return response.text or ""
            except Exception as exc:
                last_error = exc
                message = str(exc).lower()
                transient = any(token in message for token in ("503", "429", "unavailable", "resource_exhausted", "timeout"))
                if not transient or attempt == 2:
                    raise
                time.sleep((2 ** attempt) + random.uniform(0.0, 0.5))
        raise last_error


def strip_json_fences(text: str) -> str:
    """Found by direct testing: even though we explicitly wrote "return only
    a JSON array" in all three system prompts, Gemini sometimes (unlike
    Claude, whose behavior we had not seen in this project) wraps the output
    in a Markdown code fence (e.g. ```json ... ``` or just ``` ... ```).
    Before this fix, json.loads() on such input raised JSONDecodeError and
    the caller silently returned an empty array -- meaning the note/recon
    result had actually been processed but Gemini's suggestion was lost for
    no reason, with no visible error for the user.

    This function only strips the code fence -- it makes no other change to
    the content. All three callers (Overseer, PatternAdvisor, TemplateForge)
    call it before json.loads(). If there is no fence, the text is returned
    untouched."""
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped
    lines = stripped.split("\n")
    lines = lines[1:]  # first line: "```json" or just "```"
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    elif lines and lines[-1].rstrip().endswith("```"):
        lines[-1] = lines[-1].rstrip()[:-3]
    return "\n".join(lines).strip()
