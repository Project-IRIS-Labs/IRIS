#!/usr/bin/env python3
import base64
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen


BASE = "http://127.0.0.1:8770"
PASSWORD_FILE = Path(os.environ.get(
    "SOC_AUTH_FILE", Path(__file__).resolve().parents[2] / "private/ui_password"))
USERNAME = os.environ.get("SOC_USERNAME", "admin")
PASSWORD = PASSWORD_FILE.read_text(encoding="utf-8").strip()
AUTH = "Basic " + base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode()


def get(path):
    request = Request(BASE + path, headers={"Authorization": AUTH})
    with urlopen(request, timeout=10) as response:
        return response.status, json.load(response)


overview_status, overview = get("/api/overview")
list_status, listing = get("/api/incidents?page_size=2")
detail_status, detail = get("/api/incidents/" + listing["items"][0]["id"])
print(json.dumps({
    "overview_status": overview_status,
    "list_status": list_status,
    "detail_status": detail_status,
    "incidents": overview["total"],
    "malicious": overview["true_positive"],
    "first_incident": detail["id"],
    "timeline_events": len(detail["evidence"]),
}, ensure_ascii=False))
