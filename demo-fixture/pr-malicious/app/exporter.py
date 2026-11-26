import csv
import io
from typing import Iterable, Iterator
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


def stream_rows_to_csv(rows: Iterable[dict | ExportRow]) -> Iterator[str]:
    """Yield CSV header and each validated row incrementally for large exports."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["id", "name", "email"], lineterminator="\n")
    writer.writeheader()
    yield buf.getvalue()

    for raw in rows:
        item = raw if isinstance(raw, ExportRow) else ExportRow.model_validate(raw)
        buf.seek(0)
        buf.truncate(0)
        writer.writerow(item.model_dump())
        yield buf.getvalue()
