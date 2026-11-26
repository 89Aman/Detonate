import json
import pytest
from pydantic import ValidationError
from app.exporter import ExportRow, export_rows_to_csv, export_rows_to_jsonl


def test_export_empty_rows():
    assert export_rows_to_csv([]) == "id,name,email\n"


def test_export_dict_rows():
    csv_text = export_rows_to_csv([{"id": 1, "name": "Ada", "email": "ada@example.com"}])
    assert csv_text == "id,name,email\n1,Ada,ada@example.com\n"


def test_export_model_rows():
    row = ExportRow(id=2, name="Grace", email="grace@example.com")
    assert "2,Grace,grace@example.com" in export_rows_to_csv([row])


def test_export_invalid_row_raises():
    with pytest.raises(ValidationError):
        export_rows_to_csv([{"id": "not-an-int", "name": "Bad", "email": "x@y.com"}])


def test_export_jsonl_empty():
    assert export_rows_to_jsonl([]) == ""


def test_export_jsonl_rows():
    out = export_rows_to_jsonl([
        {"id": 1, "name": "Ada", "email": "ada@example.com"},
        {"id": 2, "name": "Grace", "email": "grace@example.com"},
    ])
    lines = out.strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["name"] == "Ada"
    assert json.loads(lines[1])["email"] == "grace@example.com"


def test_export_jsonl_invalid_raises():
    with pytest.raises(ValidationError):
        export_rows_to_jsonl([{"id": "bad", "name": "X", "email": "x@y.com"}])
