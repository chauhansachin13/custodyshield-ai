"""Pluggable LLM Adapter supporting OpenAI, Azure OpenAI, Gemini, and Deterministic Grounded Synthesis."""

from __future__ import annotations

import httpx

from app.config import settings


class LLMAdapter:
    """Wraps external LLM APIs with strict timeout + deterministic grounded fallback."""

    def synthesize(self, system_prompt: str, user_prompt: str, fallback_text: str) -> tuple[str, str]:
        provider = settings.llm_provider.lower().strip()
        if provider == "openai" and settings.openai_api_key:
            text = self._call_openai(system_prompt, user_prompt)
            if text:
                return text, "openai"
        elif provider == "azure" and settings.azure_openai_api_key and settings.azure_openai_endpoint:
            text = self._call_azure(system_prompt, user_prompt)
            if text:
                return text, "azure_openai"
        elif provider == "gemini" and settings.gemini_api_key:
            text = self._call_gemini(system_prompt, user_prompt)
            if text:
                return text, "gemini"

        return fallback_text, "deterministic_grounded_local"

    def _call_openai(self, system_prompt: str, user_prompt: str) -> str | None:
        try:
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                json={
                    "model": "gpt-4o-mini",
                    "temperature": 0.1,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                },
                timeout=10.0,
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
        except Exception:
            return None

    def _call_azure(self, system_prompt: str, user_prompt: str) -> str | None:
        try:
            resp = httpx.post(
                settings.azure_openai_endpoint,
                headers={"api-key": settings.azure_openai_api_key},
                json={
                    "temperature": 0.1,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                },
                timeout=10.0,
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
        except Exception:
            return None

    def _call_gemini(self, system_prompt: str, user_prompt: str) -> str | None:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={settings.gemini_api_key}"
            resp = httpx.post(
                url,
                json={"contents": [{"parts": [{"text": f"{system_prompt}\n\n{user_prompt}"}]}]},
                timeout=10.0,
            )
            resp.raise_for_status()
            return resp.json()["candidates"][0]["content"]["parts"][0]["text"]
        except Exception:
            return None


llm_adapter = LLMAdapter()
