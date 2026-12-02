"""LLM providers for the planner and copilot, in the order they are tried.

1. **Gemini on Vertex AI** if ``MICROSOC_GCP_PROJECT`` is set. Uses Application Default
   Credentials (``gcloud auth application-default login``), so there is no key to store.
2. **Llama on Groq** if ``GROQ_API_KEY`` is set.

With neither, callers use the deterministic playbook / offline copilot.
"""

from __future__ import annotations

import os

GEMINI_MODEL = os.environ.get("MICROSOC_GEMINI_MODEL", "gemini-3.8-flash")
GEMINI_FALLBACK = os.environ.get("MICROSOC_GEMINI_FALLBACK", "gemini-3.5-flash-lite")
GEMINI_LOCATION = os.environ.get("MICROSOC_GCP_LOCATION", "global")
GROQ_MODEL = os.environ.get("MICROSOC_LLM_MODEL", "llama-3.3-70b-versatile")
GROQ_FALLBACK = os.environ.get("MICROSOC_LLM_FALLBACK", "llama-3.1-8b-instant")


def model_names() -> list[tuple[str, str]]:
    """Configured (provider, model) pairs, best first. Each model has its own rate limit."""
    out = []
    if os.environ.get("MICROSOC_GCP_PROJECT"):
        out += [("gemini", m) for m in dict.fromkeys([GEMINI_MODEL, GEMINI_FALLBACK])]
    if os.environ.get("GROQ_API_KEY"):
        out += [("groq", m) for m in dict.fromkeys([GROQ_MODEL, GROQ_FALLBACK])]
    return out


def make_model(provider: str, model: str):
    if provider == "gemini":
        import google.auth
        from langchain_google_genai import ChatGoogleGenerativeAI

        project = os.environ["MICROSOC_GCP_PROJECT"]
        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        if hasattr(creds, "with_quota_project"):  # bill quota to this project, not the gcloud default
            creds = creds.with_quota_project(project)
        return ChatGoogleGenerativeAI(model=model, vertexai=True, project=project, location=GEMINI_LOCATION,
                                      credentials=creds, max_retries=1, thinking_level="low")
    from langchain_groq import ChatGroq

    return ChatGroq(model=model, temperature=0, max_retries=0)


def describe() -> str:
    """One line for the health endpoint."""
    names = [f"{p}:{m}" for p, m in model_names()]
    if not names:
        return "playbook only (no LLM configured)"
    return names[0] + (f" (fallback {', '.join(names[1:])})" if names[1:] else "")
