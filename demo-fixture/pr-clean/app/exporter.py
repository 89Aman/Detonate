import csv
import io
import json
from typing import Iterable
from pydantic import BaseModel


class ExportRow(BaseModel):
    id: int
    name: str
    email: str


def export_rows_to_csv(rows: Iterable[dict | ExportRow]) -> str:
    """Serialize validated rows into RFC-4180 CSV text."""
    validated = [r if isinstance(r, ExportRow) else ExportRow.model_validate(r) for r in rows]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["id", "name", "email"], lineterminator="\n")
    writer.writeheader()
    for item in validated:
        writer.writerow(item.model_dump())
    return buf.getvalue()


def export_rows_to_jsonl(rows: Iterable[dict | ExportRow]) -> str:
    """Serialize validated rows as newline-delimited JSON objects."""
    lines = []
    for raw in rows:
        item = raw if isinstance(raw, ExportRow) else ExportRow.model_validate(raw)
        lines.append(json.dumps(item.model_dump(), separators=(",", ":")))
    return ("\n".join(lines) + "\n") if lines else ""
