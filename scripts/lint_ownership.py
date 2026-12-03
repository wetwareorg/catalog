from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TERMS = re.compile(r"ERC-721|ERC721|ownerOf|Token-2022|x402|PAYMENT-|payTo|payer")
ALLOWED_SECTIONS = {
    Path("systems/bit-1.md"): "## Banned terms",
}


def without_allowed_section(path: Path, text: str) -> str:
    heading = ALLOWED_SECTIONS.get(path.relative_to(ROOT))
    if heading is None:
        return text

    lines = text.splitlines(keepends=True)
    matches = [index for index, line in enumerate(lines) if line.rstrip("\r\n") == heading]
    if len(matches) != 1:
        raise ValueError(f"{path}: expected exactly one {heading!r} section")
    start = matches[0]
    end = next(
        (index for index in range(start + 1, len(lines)) if lines[index].startswith("## ")),
        len(lines),
    )
    return "".join(lines[:start] + lines[end:])


def main() -> int:
    paths = (
        [ROOT / "README.md"]
        + sorted((ROOT / "systems").glob("*.md"))
        + sorted((ROOT / "docs").glob("*.md"))
        + sorted((ROOT / "skills").glob("*.md"))
        + sorted((ROOT / "ooc").glob("*.og"))
        + ([ROOT / "lean" / "AUDIT.md"] if (ROOT / "lean" / "AUDIT.md").exists() else [])
    )
    violations: list[str] = []
    for path in paths:
        relative = path.relative_to(ROOT)
        text = without_allowed_section(path, path.read_text(encoding="utf-8"))
        for match in TERMS.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            violations.append(f"{relative}:{line}: banned term {match.group(0)}")
    if violations:
        print("\n".join(violations), file=sys.stderr)
        return 1
    print(f"ownership lint passed ({len(paths)} core specifications)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
