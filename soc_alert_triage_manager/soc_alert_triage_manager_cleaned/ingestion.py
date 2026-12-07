"""ingestion.py — CSV/JSON intake (brief role 2: data import, validation and normalisation).

Validates the six mandatory columns, normalises timestamps to UTC, hashes every raw
record with SHA-256, tags MITRE ATT&CK and reports data quality.
generate_random_dataset builds a brand-new synthetic dataset on every call.
Implementation: core/ingestion.py and core/scenario_generator.py.
"""
from core.ingestion import (  # noqa: F401
    OPTIONAL_COLUMNS,
    REQUIRED_COLUMNS,
    ingest_file,
    ingest_records,
    ingest_uploaded_bytes,
    normalize_alert,
    parse_timestamp,
)
from core.scenario_generator import generate_random_dataset  # noqa: F401
