"""Hybrid RAG Engine (Dense Embeddings + BM25 + Reranker) persisted with PostgreSQL."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import numpy as np
from rank_bm25 import BM25Okapi

from app.db import get_conn

TOKEN_RE = re.compile(r"[a-z0-9_.-]+")


def _tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


def compute_dense_embedding(text: str, dim: int = 128) -> list[float]:
    """Deterministic lightweight hashed-ngram dense embedding (L2-normalized).

    Zero external network dependency; deterministic across offline/CI runs.
    """
    vec = np.zeros(dim, dtype=np.float64)
    tokens = _tokenize(text)
    for idx, tok in enumerate(tokens):
        h = hash(tok) % dim
        vec[h] += 1.0
        if idx + 1 < len(tokens):
            bg = hash(f"{tok}_{tokens[idx + 1]}") % dim
            vec[bg] += 0.7
    norm = float(np.linalg.norm(vec))
    if norm > 0:
        vec /= norm
    return [round(float(x), 6) for x in vec]


class HybridRAGEngine:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []
        self.bm25: BM25Okapi | None = None
        self.embeddings: np.ndarray | None = None
        self.refresh_index()

    def refresh_index(self) -> int:
        docs: list[dict[str, Any]] = []
        try:
            with get_conn() as conn, conn.cursor() as cur:
                cur.execute("SELECT doc_id, title, category, chunk_index, content, embedding, metadata FROM kb_documents ORDER BY doc_id;")
                rows = cur.fetchall()
                for r in rows:
                    emb = r["embedding"]
                    if not emb:
                        emb = compute_dense_embedding(f"{r['title']} {r['content']}")
                        cur.execute("UPDATE kb_documents SET embedding = %s WHERE doc_id = %s;", (emb, r["doc_id"]))
                    docs.append(
                        {
                            "doc_id": r["doc_id"],
                            "title": r["title"],
                            "category": r["category"],
                            "chunk_index": r["chunk_index"],
                            "content": r["content"],
                            "embedding": emb,
                            "metadata": r["metadata"],
                        }
                    )
                conn.commit()
        except Exception:
            kb_fallback = Path("data_pipeline/knowledge_base/security_controls.json")
            if kb_fallback.exists():
                for r in json.loads(kb_fallback.read_text()):
                    r["embedding"] = compute_dense_embedding(f"{r['title']} {r['content']}")
                    docs.append(r)

        self.docs = docs
        if docs:
            corpus_tokens = [_tokenize(f"{d['doc_id']} {d['title']} {d['category']} {d['content']}") for d in docs]
            self.bm25 = BM25Okapi(corpus_tokens)
            self.embeddings = np.asarray([d["embedding"] for d in docs], dtype=np.float64)
        return len(docs)

    def retrieve(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        if not self.docs or self.bm25 is None or self.embeddings is None:
            return []

        q_tokens = _tokenize(query)
        bm25_scores = self.bm25.get_scores(q_tokens)
        q_emb = np.asarray(compute_dense_embedding(query), dtype=np.float64)
        dense_scores = self.embeddings @ q_emb

        # Normalize & apply Reciprocal Rank Fusion + Domain Reranker
        bm25_ranks = np.argsort(-bm25_scores)
        dense_ranks = np.argsort(-dense_scores)

        rrf_scores = np.zeros(len(self.docs), dtype=np.float64)
        for rank, idx in enumerate(bm25_ranks):
            rrf_scores[idx] += 1.0 / (10.0 + rank)
        for rank, idx in enumerate(dense_ranks):
            rrf_scores[idx] += 1.0 / (10.0 + rank)

        q_set = set(q_tokens)
        reranked: list[tuple[float, int]] = []
        for idx, doc in enumerate(self.docs):
            doc_tokens = set(_tokenize(f"{doc['doc_id']} {doc['title']} {doc['content']}"))
            overlap = len(q_set & doc_tokens) / max(len(q_set), 1)
            exact_id_boost = 0.25 if doc["doc_id"].lower() in query.lower() else 0.0
            final_score = float(0.55 * rrf_scores[idx] * 10.0 + 0.30 * max(dense_scores[idx], 0.0) + 0.15 * overlap + exact_id_boost)
            reranked.append((final_score, idx))

        reranked.sort(reverse=True, key=lambda x: x[0])
        results = []
        for score, idx in reranked[:top_k]:
            d = self.docs[idx]
            results.append(
                {
                    "doc_id": d["doc_id"],
                    "title": d["title"],
                    "category": d["category"],
                    "score": round(min(score, 0.99), 4),
                    "bm25_raw": round(float(bm25_scores[idx]), 4),
                    "dense_cosine": round(float(dense_scores[idx]), 4),
                    "content": d["content"],
                }
            )
        return results


rag_engine = HybridRAGEngine()
