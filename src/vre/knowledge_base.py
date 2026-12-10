"""Offline-first access to the versioned APTT Markdown knowledge base."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class KnowledgeBaseError(ValueError):
    """Raised when a requested KB document or corpus is invalid."""


@dataclass(frozen=True, slots=True)
class KnowledgeArticle:
    kb_id: str | None
    title: str
    path: str
    category: str
    status: str
    tags: tuple[str, ...]
    content: str
    metadata: dict[str, Any]


def default_kb_root() -> Path:
    """Resolve the source checkout or packaged corpus without network/database access."""
    configured = os.environ.get("APTT_KB_PATH")
    if configured:
        root = Path(configured).expanduser().resolve()
        if not root.is_dir():
            raise KnowledgeBaseError(f"Configured KB directory does not exist: {root}")
        return root
    packaged = Path(__file__).resolve().parent / "knowledge_base"
    if packaged.is_dir():
        return packaged
    checkout = Path(__file__).resolve().parents[2] / "knowledge-base"
    if checkout.is_dir():
        return checkout
    raise KnowledgeBaseError(
        "APTT Knowledge Base was not found. Set APTT_KB_PATH to its directory."
    )


def _front_matter(content: str) -> tuple[dict[str, Any], str]:
    if not content.startswith("---\n"):
        return {}, content
    end = content.find("\n---", 4)
    if end < 0:
        raise KnowledgeBaseError("Unterminated YAML front matter.")
    raw = content[4:end]
    metadata: dict[str, Any] = {}
    current_list: str | None = None
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("  - ") and current_list:
            item = line[4:].strip()
            if ":" in item:
                key, value = item.split(":", 1)
                cleaned_value = value.strip().strip(chr(34)).strip(chr(39))
                metadata[current_list].append({key.strip(): cleaned_value})
            continue
        if line.startswith("    ") and current_list and metadata[current_list]:
            if ":" in line.strip():
                key, value = line.strip().split(":", 1)
                metadata[current_list][-1][key.strip()] = value.strip().strip("\"'")
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not value:
            metadata[key] = []
            current_list = key
        elif value.startswith("[") and value.endswith("]"):
            metadata[key] = [
                part.strip().strip("\"'")
                for part in value[1:-1].split(",")
                if part.strip()
            ]
            current_list = None
        else:
            metadata[key] = value.strip("\"'")
            current_list = None
    return metadata, content[end + 4:].lstrip("\n")


def _article(path: Path, root: Path) -> KnowledgeArticle:
    text = path.read_text(encoding="utf-8")
    metadata, body = _front_matter(text)
    relative = path.relative_to(root).as_posix()
    title_match = re.search(r"^#\s+(.+?)\s*$", body, re.MULTILINE)
    title = str(metadata.get("title") or (title_match.group(1) if title_match else path.stem))
    category = str(metadata.get("category") or path.parent.relative_to(root).as_posix())
    tags_value = metadata.get("tags", [])
    tags = tuple(tags_value) if isinstance(tags_value, list) else ()
    return KnowledgeArticle(
        kb_id=str(metadata["kb_id"]) if metadata.get("kb_id") else None,
        title=title,
        path=relative,
        category=category,
        status=str(metadata.get("status", "index")),
        tags=tags,
        content=body,
        metadata=metadata,
    )


class KnowledgeBase:
    """Deterministic local KB reader/searcher. It never opens the network or database."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or default_kb_root()).resolve()
        if not self.root.is_dir():
            raise KnowledgeBaseError(f"KB directory does not exist: {self.root}")
        self._articles_cache: list[KnowledgeArticle] | None = None

    def _paths(self) -> list[Path]:
        return sorted(
            path for path in self.root.rglob("*.md")
            if path.is_file() and not path.is_symlink() and not any(
                part.startswith(".") for part in path.relative_to(self.root).parts
            )
        )

    def articles(self) -> list[KnowledgeArticle]:
        if self._articles_cache is None:
            self._articles_cache = [
                _article(path, self.root) for path in self._paths()
            ]
        return list(self._articles_cache)

    def categories(self) -> list[dict[str, Any]]:
        articles = self.articles()
        result = []
        for path in sorted(self.root.iterdir()):
            if path.is_dir() and not path.name.startswith("."):
                category_articles = [
                    item for item in articles
                    if item.path.startswith(path.name + "/")
                    and item.path.rsplit("/", 1)[-1] != "README.md"
                    and item.path.rsplit("/", 1)[-1] != "KB-INDEX.md"
                ]
                result.append({
                    "name": path.name,
                    "path": path.name,
                    "article_count": len(category_articles),
                })
        return result

    def search(
        self,
        query: str,
        *,
        category: str | None = None,
        tag: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        terms = [term.casefold() for term in re.findall(r"[\w.-]+", query) if term]
        if not terms:
            raise KnowledgeBaseError("Search query must contain at least one term.")
        if not 1 <= limit <= 200:
            raise KnowledgeBaseError("Search limit must be between 1 and 200.")
        matches = []
        for article in self.articles():
            if category and not (
                article.category.casefold().startswith(category.casefold())
                or article.path.casefold().startswith(category.casefold().rstrip("/") + "/")
            ):
                continue
            if tag and tag.casefold() not in {item.casefold() for item in article.tags}:
                continue
            haystack = " ".join(
                [article.kb_id or "", article.title, article.category,
                 " ".join(article.tags), json.dumps(article.metadata, ensure_ascii=False),
                 article.content]
            ).casefold()
            if not all(term in haystack for term in terms):
                continue
            score = sum(
                (100 if article.kb_id and term == article.kb_id.casefold() else 0)
                + (20 if term in article.title.casefold() else 0)
                + (8 if any(term in value.casefold() for value in article.tags) else 0)
                + haystack.count(term)
                for term in terms
            )
            snippet = re.sub(r"\s+", " ", article.content)
            folded_snippet = snippet.casefold()
            first = next(
                (folded_snippet.find(term) for term in terms if term in folded_snippet),
                0,
            )
            start = max(0, first - 100)
            matches.append({
                "kb_id": article.kb_id,
                "title": article.title,
                "path": article.path,
                "category": article.category,
                "status": article.status,
                "score": score,
                "snippet": snippet[start:start + 260],
            })
        return sorted(matches, key=lambda item: (-item["score"], item["path"]))[:limit]

    def show(self, identifier: str) -> KnowledgeArticle:
        requested = identifier.replace("\\", "/")
        for article in self.articles():
            if article.kb_id == identifier or article.path == requested:
                return article
        raise KnowledgeBaseError(f"Knowledge article not found: {identifier}")

    def sources(self, identifier: str) -> list[dict[str, str]]:
        article = self.show(identifier)
        raw_sources = article.metadata.get("sources", [])
        if not isinstance(raw_sources, list):
            return []
        return [
            {str(key): str(value) for key, value in source.items()}
            for source in raw_sources
            if isinstance(source, dict)
        ]

    def validate(self) -> list[dict[str, str]]:
        errors: list[dict[str, str]] = []
        seen: dict[str, str] = {}
        paths = self._paths()
        for path in paths:
            relative = path.relative_to(self.root).as_posix()
            try:
                raw = path.read_text(encoding="utf-8")
                article = _article(path, self.root)
            except (UnicodeError, OSError, KnowledgeBaseError) as exc:
                errors.append({"path": relative, "error": str(exc)})
                continue
            is_index = path.name in {"README.md", "KB-INDEX.md"}
            if not is_index:
                required_fields = (
                    "kb_id", "title", "category", "tags", "status", "version",
                    "created", "updated", "reviewed", "review_interval_days", "sources",
                )
                for required in required_fields:
                    if required not in article.metadata:
                        errors.append({
                            "path": relative,
                            "error": f"missing metadata: {required}",
                        })
                if article.kb_id:
                    if not re.fullmatch(r"aptt\.[a-z0-9]+(?:[.-][a-z0-9]+)*", article.kb_id):
                        errors.append({"path": relative, "error": "invalid stable kb_id format"})
                    if article.kb_id in seen:
                        errors.append({
                            "path": relative,
                            "error": (
                                f"duplicate kb_id {article.kb_id} "
                                f"also in {seen[article.kb_id]}"
                            ),
                        })
                    seen[article.kb_id] = relative
                if article.status not in {"draft", "reviewed", "deprecated", "historical"}:
                    errors.append({
                        "path": relative,
                        "error": f"invalid article status: {article.status}",
                    })
                if not isinstance(article.metadata.get("tags"), list):
                    errors.append({"path": relative, "error": "tags must be a YAML list"})
                sources = article.metadata.get("sources")
                if not isinstance(sources, list) or not sources:
                    errors.append({"path": relative, "error": "article has no source records"})
                else:
                    for index, source in enumerate(sources):
                        if not isinstance(source, dict):
                            errors.append({
                                "path": relative,
                                "error": f"source record {index} must be a mapping",
                            })
                            continue
                        required_source_fields = (
                            "title",
                            "publisher",
                            "url",
                            "source_type",
                            "accessed",
                            "reliability",
                        )
                        for field in required_source_fields:
                            if not source.get(field):
                                errors.append({
                                    "path": relative,
                                    "error": f"source record {index} missing {field}",
                                })
                        if source.get("url") and not str(source["url"]).startswith(
                            ("https://", "http://")
                        ):
                            errors.append({
                                "path": relative,
                                "error": f"source record {index} has an invalid URL",
                            })
                        if source.get("reliability") not in {"high", "medium", "low"}:
                            errors.append({
                                "path": relative,
                                "error": f"source record {index} has invalid reliability",
                            })
            for target in re.findall(r"\[[^]]+\]\(([^)]+)\)", raw):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = (path.parent / target.split("#", 1)[0]).resolve()
                if not target_path.is_relative_to(self.root):
                    errors.append({
                        "path": relative,
                        "error": f"local link escapes KB root: {target}",
                    })
                elif not target_path.exists():
                    errors.append({"path": relative, "error": f"broken local link: {target}"})
        return errors
