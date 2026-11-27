"""Hybrid RAG Engine combining TF-IDF + TruncatedSVD LSA dense vectors, BM25, and Reranker."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

import numpy as np
from rank_bm25 import BM25Okapi
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize

from app.db import get_conn

logger = logging.getLogger(__name__)

TOKEN_RE = re.compile(r"[a-z0-9_.-]+")


def _tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


class HybridRAGEngine:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []
        self.bm25: BM25Okapi | None = None
        self.vectorizer: TfidfVectorizer | None = None
        self.svd: TruncatedSVD | None = None
        self.embeddings: np.ndarray | None = None
        self.refresh_index()

    def _fit_semantic_embeddings(self, docs: list[dict[str, Any]]) -> np.ndarray:
        corpus = [f"{d['doc_id']} {d['title']} {d['category']} {d['content']}" for d in docs]
        self.vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", min_df=1)
        tfidf_mat = self.vectorizer.fit_transform(corpus)
        n_comp = min(12, max(2, tfidf_mat.shape[0] - 1), tfidf_mat.shape[1])
        self.svd = TruncatedSVD(n_components=n_comp, random_state=42)
        dense = normalize(self.svd.fit_transform(tfidf_mat))
        return dense.astype(np.float64)

    def embed_query(self, query: str) -> np.ndarray:
        if self.vectorizer is None or self.svd is None:
            return np.zeros(12, dtype=np.float64)
        q_tfidf = self.vectorizer.transform([query])
        return normalize(self.svd.transform(q_tfidf))[0].astype(np.float64)

    def refresh_index(self) -> int:
        docs: list[dict[str, Any]] = []
        db_available = False
        try:
            with get_conn() as conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT doc_id, title, category, chunk_index, content, metadata FROM kb_documents ORDER BY doc_id;"
                )
                for r in cur.fetchall():
                    docs.append(
                        {
                            "doc_id": r["doc_id"],
                            "title": r["title"],
                            "category": r["category"],
                            "chunk_index": r["chunk_index"],
                            "content": r["content"],
                            "metadata": r["metadata"],
                        }
                    )
                db_available = True
        except Exception:
            kb_fallback = Path("data_pipeline/knowledge_base/security_controls.json")
            if kb_fallback.exists():
                docs = json.loads(kb_fallback.read_text())

        self.docs = docs
        if not docs:
            return 0

        corpus_tokens = [_tokenize(f"{d['doc_id']} {d['title']} {d['category']} {d['content']}") for d in docs]
        self.bm25 = BM25Okapi(corpus_tokens)
        self.embeddings = self._fit_semantic_embeddings(docs)

        if db_available:
            try:
                with get_conn() as conn, conn.cursor() as cur:
                    for idx, d in enumerate(docs):
                        vec = [round(float(v), 6) for v in self.embeddings[idx]]
                        cur.execute("UPDATE kb_documents SET embedding = %s WHERE doc_id = %s;", (vec, d["doc_id"]))
                    conn.commit()
            except Exception as exc:
                logger.warning("Skipped updating dense embeddings in Postgres: %s", exc)
        return len(docs)

    def retrieve(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        if not self.docs or self.bm25 is None or self.embeddings is None:
            return []

        q_tokens = _tokenize(query)
        bm25_scores = self.bm25.get_scores(q_tokens)
        q_emb = self.embed_query(query)
        dense_scores = self.embeddings @ q_emb

        bm25_ranks = np.argsort(-bm25_scores)
        dense_ranks = np.argsort(-dense_scores)

        rrf_scores = np.zeros(len(self.docs), dtype=np.float64)
        for rank, idx in enumerate(bm25_ranks):
            rrf_scores[idx] += 1.0 / (6.0 + rank)
        for rank, idx in enumerate(dense_ranks):
            rrf_scores[idx] += 1.0 / (6.0 + rank)

        q_set = set(q_tokens)
        reranked: list[tuple[float, int]] = []
        for idx, doc in enumerate(self.docs):
            doc_text = f"{doc['doc_id']} {doc['title']} {doc['category']} {doc['content']}".lower()
            doc_tokens = set(_tokenize(doc_text))
            overlap = len(q_set & doc_tokens) / max(len(q_set), 1)
            exact_id_boost = 0.35 if doc["doc_id"].lower() in query.lower() else 0.0
            bm25_norm = float(bm25_scores[idx] / (np.max(bm25_scores) + 1e-6))
            final_score = float(
                0.40 * bm25_norm + 0.30 * max(dense_scores[idx], 0.0) + 0.20 * (rrf_scores[idx] * 6.0) + 0.10 * overlap + exact_id_boost
            )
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
