import pytest
from pydantic import ValidationError
from app.exporter import ExportRow, export_rows_to_csv, stream_rows_to_csv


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


def test_stream_rows_to_csv():
    chunks = list(
        stream_rows_to_csv([
            {"id": 10, "name": "Linus", "email": "linus@example.com"},
            {"id": 11, "name": "Alan", "email": "alan@example.com"},
        ])
    )
    assert "".join(chunks) == (
        "id,name,email\n"
        "10,Linus,linus@example.com\n"
        "11,Alan,alan@example.com\n"
    )
