"""Persist the currently opened scan and its summary per DepGuard account."""
import json
import math
import uuid
import zlib
from datetime import datetime, timezone

from gridfs import GridFS
from gridfs.errors import NoFile, CorruptGridFile
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError
from .mongo_db import get_db


def make_entry(result, filename, project="", scan_id=None, scanned_at=None):
    scan_id = scan_id or str(uuid.uuid4())
    findings = []
    scores = []
    for path, items in result.get("vulnerabilities", {}).items():
        for item in items:
            findings.append(json.dumps([path, item.get("package_name"), item.get("id")],
                                       ensure_ascii=False, separators=(",", ":")))
            score = item.get("contextual_risk_score")
            if isinstance(score, (int, float)) and math.isfinite(score):
                scores.append(score)
    entry = {"id": scan_id, "file_name": filename[:512],
             "project": project[:512] or "unassigned:" + scan_id,
             "scanned_at": scanned_at or datetime.now(timezone.utc).isoformat(),
             "status": result["status"], "risk_summary": result["risk_summary"],
             "average_risk": sum(scores)/len(scores) if scores else None,
             "scan_duration_ms": result.get("scan_duration_ms"),
             "findings": list(dict.fromkeys(findings))}
    # Retain complete results in GridFS; very large summaries remain readable,
    # but omit finding-level comparisons rather than silently truncating them.
    if len(json.dumps(entry).encode()) > 95_000:
        entry.pop("findings")
    return entry


def remember(account_id, result, entry):
    db = get_db()
    fs = GridFS(db, collection="workspace_results")
    blob = zlib.compress(json.dumps(result, allow_nan=False).encode(), level=6)
    new_id = fs.put(blob, filename=entry["id"] + ".json.zlib", account_id=account_id)
    # One atomic operation sets the active result AND adds its history summary.
    # The original history API updates only entries, leaving this pointer intact.
    update = [{"$set": {"workspace_result_id": {"$literal": new_id},
                        "updated_at": "$$NOW",
                        "entries": {"$slice": [{"$concatArrays": [
                            {"$literal": [entry]},
                            {"$filter": {"input": {"$ifNull": ["$entries", []]},
                                         "as": "item",
                                         "cond": {"$ne": ["$$item.id", {"$literal": entry["id"]}]}}}
                        ]}, 20]}}}]
    try:
        try:
            old = db.account_history.find_one_and_update(
                {"_id": account_id}, update, upsert=True, return_document=ReturnDocument.BEFORE)
        except DuplicateKeyError:
            old = db.account_history.find_one_and_update(
                {"_id": account_id}, update, return_document=ReturnDocument.BEFORE)
    except Exception:
        # A network error can be ambiguous: do not delete a potentially
        # committed blob. Orphaned blobs can be cleaned administratively.
        raise
    previous = (old or {}).get("workspace_result_id")
    if previous and previous != new_id:
        try:
            fs.delete(previous)
        except Exception:
            # A cleanup failure must not invalidate an already committed scan.
            import logging
            logging.warning("Unable to remove superseded workspace result")
    return entry


def restore(account_id):
    db = get_db()
    fs = GridFS(db, collection="workspace_results")
    for attempt in range(2):
        row = db.account_history.find_one({"_id": account_id}, {"workspace_result_id": 1})
        pointer = (row or {}).get("workspace_result_id")
        if not pointer:
            return None
        try:
            file = fs.get(pointer)
            if file.account_id != account_id:
                raise RuntimeError("Workspace result ownership mismatch")
            return json.loads(zlib.decompress(file.read()))
        except (NoFile, CorruptGridFile):
            if attempt:
                raise
    return None
