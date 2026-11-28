from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from models import GuardianAlertRecord, GuardianSettings

DATA_DIR = Path(__file__).resolve().parent / "data"
HISTORY_FILE = DATA_DIR / "history.json"
GUARDIAN_FILE = DATA_DIR / "guardian.json"
ALERTS_FILE = DATA_DIR / "alerts.json"


def _ensure_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _read_json(path: Path, default: Any) -> Any:
    _ensure_dir()
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    _ensure_dir()
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def get_history(limit: int = 50) -> list[dict[str, Any]]:
    items = _read_json(HISTORY_FILE, [])
    return items[:limit]


def get_analysis_by_id(analysis_id: str) -> dict[str, Any] | None:
    items = _read_json(HISTORY_FILE, [])
    for item in items:
        if item.get("id") == analysis_id:
            return item
    return None


def save_analysis(record: dict[str, Any]) -> None:
    items = _read_json(HISTORY_FILE, [])
    # Prepend newest, keep max 100
    items = [item for item in items if item.get("id") != record.get("id")]
    items.insert(0, record)
    _write_json(HISTORY_FILE, items[:100])


def delete_analysis(analysis_id: str) -> bool:
    items = _read_json(HISTORY_FILE, [])
    filtered = [item for item in items if item.get("id") != analysis_id]
    if len(filtered) == len(items):
        return False
    _write_json(HISTORY_FILE, filtered)
    return True


def get_guardian_settings() -> GuardianSettings:
    raw = _read_json(GUARDIAN_FILE, None)
    if not raw:
        return GuardianSettings(
            guardian_name="Rajesh Sharma (Demo Guardian)",
            relationship="Father",
            contact_channel="whatsapp",
            contact_value="+91 98200 11223",
            alert_threshold=60,
            auto_prompt_enabled=True,
            consent_acknowledged=False,
        )
    return GuardianSettings(**raw)


def save_guardian_settings(settings: GuardianSettings) -> GuardianSettings:
    _write_json(GUARDIAN_FILE, settings.model_dump())
    return settings


def get_guardian_alerts(limit: int = 30) -> list[dict[str, Any]]:
    alerts = _read_json(ALERTS_FILE, [])
    return alerts[:limit]


def save_guardian_alert(alert: GuardianAlertRecord) -> None:
    alerts = _read_json(ALERTS_FILE, [])
    alerts.insert(0, alert.model_dump())
    _write_json(ALERTS_FILE, alerts[:50])
