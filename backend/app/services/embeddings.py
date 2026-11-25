"""100% on-premise alert & justification embedding service for Layer 2 memory."""

import hashlib
import importlib
import math
import re
from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from app.core.config import Settings, get_settings
from app.models.alert import Alert
from app.models.embedding import EMBEDDING_DIMENSION
from app.models.enums import TriageClassification
from app.services.fingerprint import sanitize_volatile_tokens

_TOKEN_RE = re.compile(r"[0-9a-zÀ-ÿ]+", re.IGNORECASE)
_CORE_ALERT_WEIGHT = 0.92
_CLOSURE_CONTEXT_WEIGHT = 0.08


class EmbeddingError(ValueError):
    """Raised when an embedding backend fails or returns an invalid vector."""


@runtime_checkable
class EmbeddingBackend(Protocol):
    """Pluggable local embedding backend contract."""

    @property
    def model_name(self) -> str:
        """Identifier persisted alongside each alert_embeddings row."""
        ...

    def embed_text(self, text: str) -> list[float]:
        """Convert plain text into a 384-dimensional float vector."""
        ...


def _l2_normalize(vector: list[float]) -> list[float]:
    norm = math.sqrt(sum(val * val for val in vector))
    if norm <= 0.0:
        return vector
    return [val / norm for val in vector]


class LocalDeterministicEmbedder:
    """Zero-network feature-hashing embedder over sanitized security tokens and n-grams."""

    def __init__(
        self,
        *,
        model_name: str = "local-hash-384",
        dimension: int = EMBEDDING_DIMENSION,
    ) -> None:
        if dimension <= 0:
            raise EmbeddingError("Embedding dimension must be positive.")
        self._model_name = model_name
        self._dimension = dimension

    @property
    def model_name(self) -> str:
        """Model identifier for persisted metadata."""
        return self._model_name

    def embed_text(self, text: str) -> list[float]:
        """Compute a deterministic L2-normalized 384-dim vector without network I/O."""
        normalized = sanitize_volatile_tokens(text).lower()
        tokens = _TOKEN_RE.findall(normalized)
        vec = [0.0] * self._dimension

        for idx, token in enumerate(tokens):
            self._accumulate(vec, f"u:{token}", 1.0)
            if idx + 1 < len(tokens):
                self._accumulate(vec, f"b:{token}_{tokens[idx + 1]}", 0.7)
            if len(token) >= 4:
                for pos in range(len(token) - 3):
                    self._accumulate(vec, f"c:{token[pos : pos + 4]}", 0.35)

        norm = math.sqrt(sum(val * val for val in vec))
        if norm <= 0.0:
            self._accumulate(vec, f"raw:{text.strip().lower() or '<empty>'}", 1.0)
        return _l2_normalize(vec)

    def _accumulate(self, vec: list[float], feature: str, weight: float) -> None:
        digest = hashlib.sha256(feature.encode("utf-8")).digest()
        slot = int.from_bytes(digest[:4], "big") % self._dimension
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[slot] += sign * weight


class LocalSentenceTransformerEmbedder:
    """Optional offline SentenceTransformer backend strictly locked to local model files."""

    def __init__(self, *, model_name: str, dimension: int = EMBEDDING_DIMENSION) -> None:
        self._model_name = model_name
        self._dimension = dimension
        try:
            st_module = importlib.import_module("sentence_transformers")
            model_cls = st_module.SentenceTransformer
            self._model = model_cls(model_name, local_files_only=True)
        except Exception as exc:
            raise EmbeddingError(
                f"Failed to load local SentenceTransformer model '{model_name}': {exc}"
            ) from exc

    @property
    def model_name(self) -> str:
        """Model identifier for persisted metadata."""
        return self._model_name

    def embed_text(self, text: str) -> list[float]:
        """Encode text offline using pre-cached local transformer weights."""
        encoded = self._model.encode(text, normalize_embeddings=True)
        vector = [float(x) for x in encoded.tolist()]
        if len(vector) != self._dimension:
            raise EmbeddingError(
                f"Expected {self._dimension}-dim embedding, got {len(vector)}."
            )
        return vector


def build_alert_embedding_text(
    alert: Alert,
    *,
    justification: str | None = None,
    classification: TriageClassification | None = None,
) -> tuple[str, str | None]:
    """Build sanitized core alert text and optional closure context text."""
    tactics = " ".join(sanitize_volatile_tokens(tactic) for tactic in alert.mitre_tactics)
    core_parts = [
        f"source={alert.source_tool}",
        f"category={sanitize_volatile_tokens(alert.category)}",
        f"title={sanitize_volatile_tokens(alert.title)}",
        f"description={sanitize_volatile_tokens(alert.description)}",
    ]
    if tactics:
        core_parts.append(f"tactics={tactics}")
    core_text = " | ".join(part for part in core_parts if part)

    context_parts: list[str] = []
    if classification is not None:
        context_parts.append(f"classification={classification.value}")
    if justification and justification.strip():
        context_parts.append(f"justification={sanitize_volatile_tokens(justification)}")
    context_text = " | ".join(context_parts) if context_parts else None
    return core_text, context_text


def format_persisted_embedded_text(core_text: str, context_text: str | None) -> str:
    """Format the sanitized text snapshot persisted in alert_embeddings.embedded_text."""
    if not context_text:
        return core_text
    return f"{core_text} || {context_text}"


def build_default_embedding_backend(settings: Settings | None = None) -> EmbeddingBackend:
    """Instantiate the configured 100% on-premise embedding backend."""
    cfg = settings or get_settings()
    if cfg.embedding_backend == "sentence_transformers":
        return LocalSentenceTransformerEmbedder(
            model_name=cfg.embedding_model_name,
            dimension=cfg.embedding_dimension,
        )
    return LocalDeterministicEmbedder(
        model_name=cfg.embedding_model_name,
        dimension=cfg.embedding_dimension,
    )


class EmbeddingService:
    """Generate and validate 384-dimensional local vectors for alerts."""

    def __init__(self, backend: EmbeddingBackend | None = None) -> None:
        self._backend = backend or build_default_embedding_backend()

    @property
    def model_name(self) -> str:
        """Return active embedding model name."""
        return self._backend.model_name

    def embed_text(self, text: str) -> list[float]:
        """Generate and validate a finite 384-dim L2-normalized embedding vector."""
        raw = self._backend.embed_text(text)
        if len(raw) != EMBEDDING_DIMENSION:
            raise EmbeddingError(
                f"Expected {EMBEDDING_DIMENSION} dimensions, got {len(raw)}."
            )
        cleaned = [float(value) for value in raw]
        if not all(math.isfinite(value) for value in cleaned):
            raise EmbeddingError("Embedding vector contains non-finite values.")
        return _l2_normalize(cleaned)

    def embed_alert(
        self,
        alert: Alert,
        *,
        justification: str | None = None,
        classification: TriageClassification | None = None,
    ) -> tuple[list[float], str]:
        """Compute embedding vector and persisted text snapshot for an alert."""
        core_text, context_text = build_alert_embedding_text(
            alert,
            justification=justification,
            classification=classification,
        )
        core_vec = self.embed_text(core_text)
        if context_text is not None:
            ctx_vec = self.embed_text(context_text)
            blended = [
                (_CORE_ALERT_WEIGHT * a) + (_CLOSURE_CONTEXT_WEIGHT * b)
                for a, b in zip(core_vec, ctx_vec, strict=True)
            ]
            final_vec = _l2_normalize(blended)
        else:
            final_vec = core_vec

        persisted_text = format_persisted_embedded_text(core_text, context_text)
        return final_vec, persisted_text

    @staticmethod
    def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
        """Compute cosine similarity between two equal-length vectors."""
        if len(vec_a) != len(vec_b) or not vec_a:
            raise EmbeddingError("Vectors must be non-empty and have matching dimensions.")
        dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
        norm_a = math.sqrt(sum(a * a for a in vec_a))
        norm_b = math.sqrt(sum(b * b for b in vec_b))
        if norm_a <= 0.0 or norm_b <= 0.0:
            return 0.0
        return max(-1.0, min(1.0, dot / (norm_a * norm_b)))
