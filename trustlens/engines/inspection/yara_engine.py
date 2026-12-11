"""Pre-compiled YARA-X rule manager for isolated worker startup."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import yara_x


@dataclass(frozen=True)
class YaraMatchInfo:
    """Single deterministic YARA match record."""

    rule_identifier: str
    namespace: str
    tags: tuple[str, ...]
    meta: dict[str, object]
    offset: int | None = None
    length: int | None = None


class CompiledYaraScanner:
    """Compiles .yar files once, caches serialized binary rules, and scans byte buffers."""

    def __init__(self, rules: yara_x.Rules, source_fingerprint: str) -> None:
        self._rules = rules
        self.source_fingerprint = source_fingerprint

    @classmethod
    def from_directory(
        cls,
        yara_dir: Path,
        *,
        cache_path: Path | None = None,
    ) -> CompiledYaraScanner:
        """Load compiled rules from cache if source hash matches; otherwise compile & serialize."""
        yar_files = sorted(yara_dir.glob("*.yar")) + sorted(yara_dir.glob("*.yara"))
        hasher = hashlib.sha256()
        sources: list[tuple[str, str]] = []
        for path in yar_files:
            text = path.read_text(encoding="utf-8")
            hasher.update(path.name.encode("utf-8"))
            hasher.update(text.encode("utf-8"))
            sources.append((path.stem, text))
        fingerprint = hasher.hexdigest()

        meta_cache = Path(f"{cache_path}.sha256") if cache_path else None
        if (
            cache_path is not None
            and meta_cache is not None
            and cache_path.exists()
            and meta_cache.exists()
            and meta_cache.read_text(encoding="utf-8").strip() == fingerprint
        ):
            with cache_path.open("rb") as fh:
                rules = yara_x.Rules.deserialize_from(fh)
            return cls(rules=rules, source_fingerprint=fingerprint)

        compiler = yara_x.Compiler()
        for namespace, src in sources:
            compiler.new_namespace(namespace)
            compiler.add_source(src)
        rules = compiler.build()

        if cache_path is not None and meta_cache is not None:
            try:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                with cache_path.open("wb") as fh:
                    rules.serialize_into(fh)
                meta_cache.write_text(fingerprint, encoding="utf-8")
            except OSError:
                # Low-integrity worker processes may lack write access to data/yara;
                # keep compiled rules in memory cleanly without failing.
                pass

        return cls(rules=rules, source_fingerprint=fingerprint)

    def scan_bytes(self, data: bytes) -> list[YaraMatchInfo]:
        """Scan an in-memory byte buffer without executing anything."""
        scanner = yara_x.Scanner(self._rules)
        results = scanner.scan(data)
        matches: list[YaraMatchInfo] = []
        for rule in results.matching_rules:
            offset: int | None = None
            length: int | None = None
            for pattern in rule.patterns:
                if pattern.matches:
                    offset = int(pattern.matches[0].offset)
                    length = int(pattern.matches[0].length)
                    break
            meta_dict = {k: v for k, v in rule.metadata}
            matches.append(
                YaraMatchInfo(
                    rule_identifier=rule.identifier,
                    namespace=rule.namespace,
                    tags=tuple(rule.tags),
                    meta=meta_dict,
                    offset=offset,
                    length=length,
                )
            )
        return matches
