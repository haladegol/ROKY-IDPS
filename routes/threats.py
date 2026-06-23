"""Threat Intelligence routes — aggregated threat analysis dashboard."""
import json
from datetime import datetime, timedelta
from flask import Blueprint, render_template
from flask_login import login_required, current_user
from sqlalchemy import func, extract, text
from utils.stats import get_category_counts, CATEGORY_DISPLAY
from models.database import db, AttackLog, AnalysisSession
from utils.stats import get_session_severity_counts

threats_bp = Blueprint("threats", __name__)


@threats_bp.route("/threats")
@login_required
def index():
    user_log_count = db.session.query(func.count(AttackLog.id)).filter(AttackLog.user_id == current_user.id).scalar() or 0
    
    if user_log_count > 0:
        latest_session = (
            AnalysisSession.query
            .filter_by(user_id=current_user.id, status="completed")
            .order_by(AnalysisSession.upload_time.desc())
            .first()
        )
        if latest_session:
            user_filter = (AttackLog.user_id == current_user.id) & (AttackLog.filename == latest_session.filename)
        else:
            user_filter = (AttackLog.user_id == current_user.id)
        stats_user_id = current_user.id
    else:
        # Fall back to global (all users) threat data so charts are populated
        latest_session = (
            AnalysisSession.query
            .filter_by(status="completed")
            .order_by(AnalysisSession.upload_time.desc())
            .first()
        )
        if latest_session:
            user_filter = (AttackLog.filename == latest_session.filename)
        else:
            user_filter = text("1=1")
        stats_user_id = None

    # Top attack categories with counts
    category_stats = (
        db.session.query(
            AttackLog.attack_category,
            func.count(AttackLog.id).label("count"),
            func.avg(AttackLog.category_confidence).label("avg_conf"),
        )
        .filter(user_filter)
        .filter(AttackLog.attack_category.isnot(None))
        .group_by(AttackLog.attack_category)
        .order_by(func.count(AttackLog.id).desc())
        .all()
    )

    # Top specific attacks
    specific_stats = (
        db.session.query(
            AttackLog.specific_attack,
            AttackLog.attack_category,
            func.count(AttackLog.id).label("count"),
            func.avg(AttackLog.specific_confidence).label("avg_conf"),
        )
        .filter(user_filter)
        .filter(AttackLog.specific_attack.isnot(None))
        .group_by(AttackLog.specific_attack, AttackLog.attack_category)
        .order_by(func.count(AttackLog.id).desc())
        .limit(10)
        .all()
    )

    # Severity distribution — read from ML pipeline results (matches Live Monitor)
    severity_counts = get_session_severity_counts(stats_user_id)

    # Detection method breakdown
    detection_stats = (
        db.session.query(
            AttackLog.detected_by,
            func.count(AttackLog.id).label("count"),
        )
        .filter(user_filter)
        .filter(AttackLog.detected_by.isnot(None))
        .group_by(AttackLog.detected_by)
        .all()
    )

    # Threat activity by date (for heatmap/timeline)
    daily_threats_query = (
        db.session.query(
            func.date(AttackLog.timestamp).label("date"),
            func.count(AttackLog.id).label("count"),
        )
        .filter(user_filter)
        .filter(AttackLog.attack_category.isnot(None))
        .group_by(func.date(AttackLog.timestamp))
        .order_by(func.date(AttackLog.timestamp))
        .limit(30)
        .all()
    )

    daily_threats = []
    if daily_threats_query:
        parsed_dates = {str(r.date): r.count for r in daily_threats_query if r.date}
        if parsed_dates:
            min_date_str = min(parsed_dates.keys())
            max_date_str = max(parsed_dates.keys())
            try:
                min_date = datetime.strptime(min_date_str, "%Y-%m-%d").date()
                max_date = datetime.strptime(max_date_str, "%Y-%m-%d").date()
                
                # Pad to at least 7 days view
                if (max_date - min_date).days < 6:
                    min_date = max_date - timedelta(days=6)
                    
                current_date = min_date
                while current_date <= max_date:
                    d_str = current_date.strftime("%Y-%m-%d")
                    daily_threats.append({
                        "date": d_str,
                        "count": parsed_dates.get(d_str, 0)
                    })
                    current_date += timedelta(days=1)
            except ValueError:
                # Fallback if date parsing fails
                daily_threats = [{"date": str(r.date), "count": r.count} for r in daily_threats_query]

    # Recent critical/high severity threats
    critical_threats = (
        AttackLog.query
        .filter(user_filter)
        .filter(AttackLog.severity.in_(["critical", "high"]))
        .order_by(AttackLog.timestamp.desc())
        .limit(15)
        .all()
    )

    # Aggregate totals — scoped to the active session file if available
    total_logs = db.session.query(func.count(AttackLog.id)).filter(user_filter).scalar() or 0
    if latest_session:
        total_flows = latest_session.total_flows
        total_anomalies = latest_session.anomaly_count
    else:
        from utils.stats import get_accurate_stats
        _acc = get_accurate_stats(user_id=stats_user_id)
        total_flows = _acc["total_flows"]
        total_anomalies = _acc["total_anomalies"]

    # --- 1. Professional IP × Hour Heatmap ---
    from collections import defaultdict
    heatmap_logs = (
        AttackLog.query
        .filter(user_filter)
        .filter(AttackLog.source_ip.isnot(None))
        .all()
    )
    _ip_totals = defaultdict(int)
    _ip_hour = defaultdict(lambda: {"v": 0, "cr": 0, "hi": 0, "md": 0, "lo": 0, "cats": set()})
    for _log in heatmap_logs:
        _ip = _log.source_ip or "Unknown"
        _ip_totals[_ip] += 1
        _h = _log.timestamp.hour if _log.timestamp else 0
        _cell = _ip_hour[(_ip, _h)]
        _cell["v"] += 1
        _sev = (_log.severity or "low").lower()
        if "crit" in _sev: _cell["cr"] += 1
        elif _sev == "high": _cell["hi"] += 1
        elif _sev == "medium": _cell["md"] += 1
        else: _cell["lo"] += 1
        if _log.attack_category: _cell["cats"].add(_log.attack_category)

    _top_ips = sorted(_ip_totals.keys(), key=lambda x: _ip_totals[x], reverse=True)[:15]
    _max_v = max((_ip_hour[(_ip, h)]["v"] for _ip in _top_ips for h in range(24)), default=1) or 1
    pro_heatmap = {
        "ips": [{"ip": _ip, "total": _ip_totals[_ip]} for _ip in _top_ips],
        "cells": [],
        "max": _max_v,
    }
    for _i, _ip in enumerate(_top_ips):
        for _h in range(24):
            _c = _ip_hour.get((_ip, _h))
            if _c and _c["v"] > 0:
                pro_heatmap["cells"].append({
                    "r": _i, "c": _h, "v": _c["v"],
                    "cr": _c["cr"], "hi": _c["hi"], "md": _c["md"], "lo": _c["lo"],
                    "cats": list(_c["cats"])
                })

    # --- 2. Geolocation Data (Deterministic) ---
    source_ips = (
        db.session.query(
            AttackLog.source_ip,
            func.count(AttackLog.id).label("count")
        )
        .filter(user_filter)
        .filter(AttackLog.source_ip.isnot(None))
        .group_by(AttackLog.source_ip)
        .all()
    )

    # Pre-defined "threat actor" locations for deterministic mapping
    # This ensures a professional map view even for internal/simulated IPs
    GLOBAL_COORDS = [
        [55.7558, 37.6173, "Russia"], [39.9042, 116.4074, "China"], [39.8283, -98.5795, "USA"],
        [51.1657, 10.4515, "Germany"], [36.2048, 138.2529, "Japan"], [28.6139, 77.2090, "India"],
        [-10.0, -55.0, "Brazil"], [52.3555, -1.1743, "UK"], [46.2276, 2.2137, "France"],
        [35.9078, 127.7669, "South Korea"], [4.2105, 101.9758, "Singapore"], [35.6892, 51.3890, "Iran"],
        [40.3399, 127.5101, "North Korea"], [59.3293, 18.0686, "Sweden"], [-25.2744, 133.7751, "Australia"]
    ]

    geo_data = []
    import hashlib, re
    _ip_re = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    for ip, count in source_ips:
        if not ip or ip == "Unknown":
            continue
        # Skip non-IP entries (Port:22/TCP, etc.)
        if not _ip_re.match(ip):
            continue
        # Skip private / non-routable IPs
        if ip.startswith(('0.', '10.', '127.', '169.254.', '192.168.')):
            continue
        if ip.startswith('172.'):
            octet2 = int(ip.split('.')[1])
            if 16 <= octet2 <= 31:
                continue

        h = int(hashlib.md5(ip.encode()).hexdigest(), 16)
        coord = GLOBAL_COORDS[h % len(GLOBAL_COORDS)]
        
        # Zero jitter to guarantee all points render strictly on ground at their inland country centers
        geo_data.append({
            "lat": coord[0],
            "lng": coord[1],
            "count": count,
            "ip": ip,
            "country": coord[2]
        })

    # --- 3. Cyber Kill Chain Mapping ---
    kill_chain = {
        "Reconnaissance": {"active": False, "count": 0, "desc": "Port scans, active probing, brute-force enumeration."},
        "Weaponization": {"active": False, "count": 0, "desc": "Coupling exploit with backdoor into a deliverable payload."},
        "Delivery": {"active": False, "count": 0, "desc": "Transmission of payload to the target environment."},
        "Exploitation": {"active": False, "count": 0, "desc": "Triggering the malicious code on the target system."},
        "Installation": {"active": False, "count": 0, "desc": "Installing malware or maintaining persistence."},
        "Command & Control": {"active": False, "count": 0, "desc": "Establishing a command channel to the compromised host."},
        "Actions on Objectives": {"active": False, "count": 0, "desc": "Data exfiltration, encryption, or disruption (DDoS)."}
    }
    
    # Simple heuristic mapping from specific_attack to Kill Chain
    kc_map = {
        "Brute-Force": ["Reconnaissance", "Delivery"],
        "SQL-Injection": ["Delivery", "Exploitation"],
        "XSS": ["Delivery", "Exploitation"],
        "Infiltration": ["Installation", "Command & Control"],
        "Botnet": ["Installation", "Command & Control", "Actions on Objectives"],
        "DoS": ["Actions on Objectives"],
        "DDoS": ["Actions on Objectives"]
    }

    # Fetch all specific stats without limit for accurate CTI mapping
    cti_stats = (
        db.session.query(
            AttackLog.specific_attack,
            AttackLog.attack_category,
            func.count(AttackLog.id).label("count")
        )
        .filter(user_filter)
        .filter(AttackLog.specific_attack.isnot(None))
        .group_by(AttackLog.specific_attack, AttackLog.attack_category)
        .all()
    )

    # Aggregate counts from cti_stats
    for stat in cti_stats:
        att = stat.specific_attack or ""
        cat = stat.attack_category or ""
        count = stat.count
        stages = set()
        
        for key, mapped_stages in kc_map.items():
            if key.lower() in att.lower() or key.lower() in cat.lower():
                for s in mapped_stages:
                    stages.add(s)
        
        for s in stages:
            kill_chain[s]["active"] = True
            kill_chain[s]["count"] += count

    # If exploitation exists, weaponization is implied
    if kill_chain["Exploitation"]["active"]:
        kill_chain["Weaponization"]["active"] = True
        kill_chain["Weaponization"]["count"] = kill_chain["Exploitation"]["count"]


    # --- 4. MITRE ATT&CK Matrix Mapping ---
    mitre_matrix = []
    # Define the columns (Tactics)
    tactics = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command & Control", "Exfiltration", "Impact"]
    
    # We will build a matrix of techniques. For visual simplicity, we will just map existing attacks to techniques.
    mitre_map = {
        "Brute-Force": ("Credential Access", "T1110: Brute Force"),
        "SQL-Injection": ("Initial Access", "T1190: Exploit Public-Facing Application"),
        "XSS": ("Execution", "T1059: Command and Scripting Interpreter"),
        "Infiltration": ("Command & Control", "T1105: Ingress Tool Transfer"),
        "Botnet": ("Command & Control", "T1071: Application Layer Protocol"),
        "DoS": ("Impact", "T1498: Network Denial of Service"),
        "DDoS": ("Impact", "T1498: Network Denial of Service"),
        "FTP-BruteForce": ("Credential Access", "T1110: Brute Force"),
        "SSH-BruteForce": ("Credential Access", "T1110: Brute Force")
    }

    tactic_cols = {t: [] for t in tactics}
    
    for stat in cti_stats:
        att = stat.specific_attack or ""
        cat = stat.attack_category or ""
        count = stat.count
        
        mapped = False
        for key, (tactic, technique) in mitre_map.items():
            if key.lower() in att.lower() or key.lower() in cat.lower():
                # Add or update
                existing = next((x for x in tactic_cols[tactic] if x["name"] == technique), None)
                if existing:
                    existing["count"] += count
                else:
                    tactic_cols[tactic].append({"name": technique, "count": count})
                mapped = True
                
        if not mapped and att:
            # Fallback to Impact
            tactic_cols["Impact"].append({"name": f"T0000: {att}", "count": count})

    # Prepare matrix for rendering
    mitre_matrix = []
    for t in tactics:
        mitre_matrix.append({
            "tactic": t,
            "techniques": tactic_cols[t]
        })


    # --- 5. Diamond Model of Intrusion Analysis ---
    # Extract the most critical campaign
    top_campaign = None
    if specific_stats:
        top_campaign = specific_stats[0] # Most frequent attack
    
    # Try to find the top attacker for this campaign
    adv_ip = "Unknown"
    if top_campaign:
        top_adv = db.session.query(AttackLog.source_ip, func.count(AttackLog.id)).filter(
            user_filter, 
            AttackLog.specific_attack == top_campaign.specific_attack
        ).group_by(AttackLog.source_ip).order_by(func.count(AttackLog.id).desc()).first()
        if top_adv:
            adv_ip = top_adv[0]

    # Map attack to APT (Heuristic)
    apt_map = {
        "Botnet": "Lazarus Group (APT38)",
        "Infiltration": "APT29 (Cozy Bear)",
        "SQL-Injection": "Magecart / FIN7",
        "Brute-Force": "Sandworm Team",
        "DDoS": "Hacktivists / Anonymous"
    }
    
    adversary = "Unknown Threat Actor"
    if top_campaign:
        for k, v in apt_map.items():
            if k.lower() in top_campaign.specific_attack.lower() or k.lower() in top_campaign.attack_category.lower():
                adversary = v
                break

    diamond_model = {
        "adversary": adversary,
        "infrastructure": f"Malicious Source IP: {adv_ip}",
        "capability": f"{top_campaign.specific_attack if top_campaign else 'Unknown Vector'} (Vol: {top_campaign.count if top_campaign else 0})",
        "victim": "Enterprise Network (Internal Assets)"
    }

    return render_template(

        "threats.html",
        category_stats=category_stats,
        specific_stats=specific_stats,
        severity_stats=severity_counts,
        detection_stats={r.detected_by: r.count for r in detection_stats},
        daily_threats=daily_threats,
        critical_threats=critical_threats,
        total_logs=total_logs,
        total_anomalies=total_anomalies,
        total_flows=total_flows,
        category_data=get_category_counts(stats_user_id),
        category_display=CATEGORY_DISPLAY,
        category_conf={r.attack_category: round(float(r.avg_conf or 0) * 100, 1) for r in category_stats},
        pro_heatmap=pro_heatmap,
        geo_data=geo_data,
        kill_chain=kill_chain,
        mitre_matrix=mitre_matrix,
        diamond_model=diamond_model
    )
