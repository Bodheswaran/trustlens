"""Deterministic YAML knowledge template loader."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from trustlens.core.orchestration.rules import validate_non_alarmist_text


@dataclass(frozen=True)
class KnowledgeEntry:
    """Plain-language and technical explanation entry backed by YAML."""

    key: str
    title: str
    capability_statement: str
    user_summary: str
    technical_note: str
    what_to_do: str

    def __post_init__(self) -> None:
        for field_name, val in (
            ("title", self.title),
            ("capability_statement", self.capability_statement),
            ("user_summary", self.user_summary),
            ("technical_note", self.technical_note),
            ("what_to_do", self.what_to_do),
        ):
            validate_non_alarmist_text(val, field_name=field_name)


class KnowledgeStore:
    """In-memory deterministic knowledge lookup backed by data/knowledge/*.yaml."""

    def __init__(self) -> None:
        self._entries: dict[str, KnowledgeEntry] = {}

    def register(self, entry: KnowledgeEntry) -> None:
        self._entries[entry.key] = entry

    def get(self, key: str) -> KnowledgeEntry | None:
        return self._entries.get(key)

    def all(self) -> list[KnowledgeEntry]:
        return list(self._entries.values())

    def load_yaml_file(self, path: Path) -> int:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not raw:
            return 0
        items = raw.get("entries", []) if isinstance(raw, dict) else raw
        count = 0
        for item in items:
            entry = KnowledgeEntry(
                key=item["key"],
                title=item["title"],
                capability_statement=item["capability_statement"],
                user_summary=item["user_summary"],
                technical_note=item["technical_note"],
                what_to_do=item["what_to_do"],
            )
            self.register(entry)
            count += 1
        return count

    def load_directory(self, directory: Path) -> int:
        if not directory.exists():
            return 0
        total = 0
        for path in sorted(directory.glob("*.y*ml")):
            total += self.load_yaml_file(path)
        return total
