"""Standalone CLI commands for the offline APTT Knowledge Base."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from vre.knowledge_base import KnowledgeBase, KnowledgeBaseError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aptt kb",
        description="Browse and validate the offline APTT Knowledge Base.",
    )
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("categories", help="List top-level KB categories.")
    search = actions.add_parser("search", help="Search articles offline.")
    search.add_argument("query")
    search.add_argument("--category")
    search.add_argument("--tag")
    search.add_argument("--limit", type=int, default=20)
    search.add_argument("--json", action="store_true")
    show = actions.add_parser("show", help="Display an article by KB ID or relative path.")
    show.add_argument("identifier")
    show.add_argument("--json", action="store_true")
    sources = actions.add_parser("sources", help="List an article's source records.")
    sources.add_argument("identifier")
    sources.add_argument("--json", action="store_true")
    validate = actions.add_parser("validate", help="Validate metadata and local Markdown links.")
    validate.add_argument("--json", action="store_true")
    return parser


def run_kb_cli(argv: Sequence[str] | None = None) -> None:
    """Run KB-only commands using Python's standard library and local Markdown."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "kb":
        arguments.pop(0)
    args = _parser().parse_args(arguments)
    try:
        kb = KnowledgeBase()
        if args.action == "categories":
            print(json.dumps(kb.categories(), ensure_ascii=False, indent=2))
        elif args.action == "search":
            results = kb.search(
                args.query, category=args.category, tag=args.tag, limit=args.limit
            )
            if args.json:
                print(json.dumps(results, ensure_ascii=False, indent=2))
            else:
                for item in results:
                    print(
                        f"{item['kb_id'] or item['path']} | {item['title']} "
                        f"| {item['status']} | {item['path']}"
                    )
                    print(f"    {item['snippet']}")
                if not results:
                    print("No matching knowledge-base articles.")
        elif args.action == "show":
            article = kb.show(args.identifier)
            if args.json:
                print(json.dumps({
                    "kb_id": article.kb_id,
                    "title": article.title,
                    "path": article.path,
                    "category": article.category,
                    "status": article.status,
                    "tags": article.tags,
                    "metadata": article.metadata,
                    "content": article.content,
                }, ensure_ascii=False, indent=2))
            else:
                print(f"# {article.title}")
                print(f"KB ID: {article.kb_id or 'index'}")
                print(f"Path: {article.path}")
                print(f"Status: {article.status}\n")
                print(article.content)
        elif args.action == "sources":
            print(json.dumps(kb.sources(args.identifier), ensure_ascii=False, indent=2))
        elif args.action == "validate":
            errors = kb.validate()
            print(json.dumps({
                "valid": not errors,
                "errors": errors,
                "error_count": len(errors),
            }, ensure_ascii=False, indent=2))
            if errors:
                raise SystemExit(1)
    except KnowledgeBaseError as exc:
        print(f"aptt kb: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
