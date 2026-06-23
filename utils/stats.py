"""Shared statistics utility — deduplicates AnalysisSession data by filename
to produce accurate aggregate numbers across the HADES platform."""
import json
from sqlalchemy import func
from models.database import db, AnalysisSession


def get_accurate_stats(user_id=None):
    """Return accurate, deduplicated stats from AnalysisSession."""
    query = db.session.query(
        AnalysisSession.filename,
        func.max(AnalysisSession.total_flows).label("flows"),
        func.max(AnalysisSession.anomaly_count).label("anomalies"),
        func.max(AnalysisSession.normal_count).label("normals"),
    )
    if user_id is not None:
        query = query.filter(AnalysisSession.user_id == user_id)
    rows = query.group_by(AnalysisSession.filename).all()

    total_flows = sum(r.flows or 0 for r in rows)
    total_anomalies = sum(r.anomalies or 0 for r in rows)
    total_normal = sum(r.normals or 0 for r in rows)
    if total_normal == 0 and total_flows > 0:
        total_normal = total_flows - total_anomalies

    return {
        "total_flows": total_flows,
        "total_anomalies": total_anomalies,
        "total_normal": total_normal,
        "unique_files": len(rows),
        "detection_rate": round(total_anomalies / total_flows * 100, 2) if total_flows > 0 else 0,
    }


def get_session_severity_counts(user_id, session_id=None):
    """Return CVSS-mapped severity counts from the latest completed session or a specific session.
    Single authoritative source: critical, high, medium, low, info.
    """
    ZERO = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    
    query = AnalysisSession.query
    if user_id is not None:
        query = query.filter_by(user_id=user_id)
        
    if session_id:
        query = query.filter_by(id=session_id)
    else:
        query = query.filter_by(status="completed").order_by(AnalysisSession.upload_time.desc())
        
    session_data = query.with_entities(
        AnalysisSession.normal_count,
        func.json_extract(AnalysisSession.results_json, '$.summary.severity_distribution')
    ).first()

    if not session_data or not session_data[1]:
        return ZERO

    try:
        sev_dist = json.loads(session_data[1])
        return {
            "critical": int(sev_dist.get("critical", 0)),
            "high":     int(sev_dist.get("high",     0)),
            "medium":   int(sev_dist.get("medium",   0)),
            "low":      int(sev_dist.get("low",      0)),
            "info":     int(session_data[0] or 0),
        }
    except Exception:
        return ZERO


# ── CANONICAL CATEGORY KEYS ────────────────────────────────────────────────────
CATEGORY_KEYS = ["DOS+DDOS", "BOTNET", "INFILTRATION", "WEB_ATTACKS", "BRUTE_FORCE"]

CATEGORY_DISPLAY = {
    "DOS+DDOS":    "DoS / DDoS",
    "BOTNET":      "Botnet",
    "INFILTRATION":"Infiltration",
    "WEB_ATTACKS": "Web Attacks",
    "BRUTE_FORCE": "Brute Force",
}


def _map_to_canon(label_lower):
    """Map a raw CSV label (lower-cased) to one of the 5 canonical category keys."""
    if any(x in label_lower for x in ("ddos", "loic", "hoic")):
        return "DOS+DDOS"
    if any(x in label_lower for x in ("dos ", "dos-", "hulk", "goldeneye", "slowhttp", "slowloris")):
        return "DOS+DDOS"
    if "bot" in label_lower:
        return "BOTNET"
    if any(x in label_lower for x in ("infilter", "infiltration")):
        return "INFILTRATION"
    if any(x in label_lower for x in ("sql", "xss", "web attack", "injection",
                                       "brute force -web", "brute force -xss")):
        return "WEB_ATTACKS"
    if any(x in label_lower for x in ("ftp", "ssh", "brute")):
        return "BRUTE_FORCE"
    if any(x in label_lower for x in ("portscan", "port scan", "scan", "recon")):
        return "DOS+DDOS"
    return None


def get_category_counts(user_id):
    """Single authoritative source for attack category counts across ALL pages.

    Priority:
      1. full_file_stats.category_distribution_file  (scaled to full dataset)
      2. summary.category_distribution               (ML-predicted, also scaled)
      3. DB AttackLog row counts                      (sample only, least accurate)

    Always returns all 5 canonical keys (0 when absent):
        {"DOS+DDOS": N, "BOTNET": N, "INFILTRATION": N,
         "WEB_ATTACKS": N, "BRUTE_FORCE": N}
    """
    ZERO = {k: 0 for k in CATEGORY_KEYS}

    query = AnalysisSession.query
    if user_id is not None:
        query = query.filter_by(user_id=user_id)
        
    session_data = (
        query.filter_by(status="completed")
        .order_by(AnalysisSession.upload_time.desc())
        .with_entities(
            func.json_extract(AnalysisSession.results_json, '$.full_file_stats.category_distribution_file'),
            func.json_extract(AnalysisSession.results_json, '$.summary.category_distribution')
        )
        .first()
    )
    
    if not session_data:
        return ZERO

    # Priority 1: category_distribution_file (raw CSV labels, scaled)
    if session_data[0]:
        try:
            raw_cat = json.loads(session_data[0])
            result = dict(ZERO)
            for raw_key, cnt in raw_cat.items():
                mapped = _map_to_canon(raw_key.lower())
                if mapped:
                    result[mapped] = result.get(mapped, 0) + int(cnt)
            if any(v > 0 for v in result.values()):
                return result
        except Exception:
            pass

    # Priority 2: summary.category_distribution (canonical keys, scaled)
    if session_data[1]:
        try:
            sum_cat = json.loads(session_data[1])
            result = dict(ZERO)
            for k, v in sum_cat.items():
                canon = k.upper()
                if canon in result:
                    result[canon] = result.get(canon, 0) + int(v)
                else:
                    mapped = _map_to_canon(k.lower())
                    if mapped:
                        result[mapped] = result.get(mapped, 0) + int(v)
            if any(v > 0 for v in result.values()):
                return result
        except Exception:
            pass

    # Priority 3: DB row counts (fallback — sample rows only)
    from models.database import AttackLog
    log_query = db.session.query(AttackLog.attack_category, func.count(AttackLog.id))
    if user_id is not None:
        log_query = log_query.filter_by(user_id=user_id)
    db_rows = (
        log_query.filter(AttackLog.attack_category.isnot(None))
        .group_by(AttackLog.attack_category)
        .all()
    )
    if db_rows:
        result = dict(ZERO)
        for cat, cnt in db_rows:
            key = (cat or "").upper()
            if key in result:
                result[key] = cnt
        return result

    return ZERO
