"""Real OpenAI embeddings via the REST API (httpx). Raises on failure; never fabricates."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import AsyncIterator

import httpx

OPENAI_EMBEDDINGS_URL = "https://api.openai.com/v1/embeddings"
CHARS_PER_TOKEN_ESTIMATE = 3  # conservative: real text averages ~4 chars/token
MAX_BATCH_ITEMS = 64


class EmbeddingError(RuntimeError):
    pass


def estimate_tokens(text: str) -> int:
    return len(text) // CHARS_PER_TOKEN_ESTIMATE + 1


class TokenRateLimiter:
    """Sliding 60s window limiter so we stay under the account's tokens-per-minute cap."""

    def __init__(self, tokens_per_minute: int) -> None:
        self.tokens_per_minute = tokens_per_minute
        self._events: deque[tuple[float, int]] = deque()

    async def acquire(self, tokens: int) -> None:
        tokens = min(tokens, self.tokens_per_minute)
        while True:
            now = time.monotonic()
            while self._events and now - self._events[0][0] >= 60.0:
                self._events.popleft()
            if sum(t for _, t in self._events) + tokens <= self.tokens_per_minute:
                self._events.append((now, tokens))
                return
            await asyncio.sleep(max(self._events[0][0] + 60.0 - now, 0.5))


async def _embed_batch(
    client: httpx.AsyncClient, api_key: str, batch: list[str], model: str, dimensions: int
) -> list[list[float]]:
    last_error = "unknown error"
    for attempt in range(8):
        resp = await client.post(
            OPENAI_EMBEDDINGS_URL,
            headers={"Authorization": f"Bearer {api_key}"},
            json={"model": model, "input": batch},
        )
        if resp.status_code == 200:
            data = sorted(resp.json()["data"], key=lambda d: d["index"])
            vectors: list[list[float]] = [d["embedding"] for d in data]
            if len(vectors) != len(batch) or any(len(v) != dimensions for v in vectors):
                raise EmbeddingError(
                    f"Embedding response shape mismatch (expected {len(batch)}x{dimensions})"
                )
            return vectors
        if resp.status_code == 429:
            error = resp.json().get("error", {})
            if error.get("type") == "insufficient_quota" or error.get("code") in (
                "insufficient_quota",
                "credit_balance_exhausted",
            ):
                # Billing problem, not a transient rate limit: retrying cannot help.
                raise EmbeddingError(f"OpenAI billing: {error.get('message', 'no message')}")
        if resp.status_code in (429, 500, 502, 503, 504):
            last_error = f"HTTP {resp.status_code}"
            retry_after = resp.headers.get("retry-after")
            delay = float(retry_after) if retry_after and retry_after.isdigit() else 2**attempt
            await asyncio.sleep(min(delay, 65.0))
            continue
        # Do not echo the full body for auth errors; status + OpenAI's error message is enough.
        message = resp.json().get("error", {}).get("message", "no message")
        raise EmbeddingError(f"OpenAI embeddings failed: HTTP {resp.status_code}: {message}")
    raise EmbeddingError(f"OpenAI embeddings failed after retries: {last_error}")


async def embed_batches(
    client: httpx.AsyncClient,
    api_key: str,
    texts: list[str],
    *,
    model: str,
    dimensions: int = 1536,
    tokens_per_minute: int = 30_000,
) -> AsyncIterator[tuple[int, list[list[float]]]]:
    """Yield (start_index, vectors) per batch, paced to stay under tokens_per_minute."""
    limiter = TokenRateLimiter(tokens_per_minute)
    max_batch_tokens = max(tokens_per_minute // 2, 1)
    start = 0
    while start < len(texts):
        end, budget = start, 0
        while end < len(texts) and end - start < MAX_BATCH_ITEMS:
            cost = estimate_tokens(texts[end])
            if end > start and budget + cost > max_batch_tokens:
                break
            budget += cost
            end += 1
        await limiter.acquire(budget)
        yield start, await _embed_batch(client, api_key, texts[start:end], model, dimensions)
        start = end


async def embed_texts(
    client: httpx.AsyncClient,
    api_key: str,
    texts: list[str],
    *,
    model: str,
    dimensions: int = 1536,
    tokens_per_minute: int = 30_000,
) -> list[list[float]]:
    vectors: list[list[float]] = []
    async for _, batch_vectors in embed_batches(
        client, api_key, texts, model=model, dimensions=dimensions,
        tokens_per_minute=tokens_per_minute,
    ):
        vectors.extend(batch_vectors)
    return vectors
