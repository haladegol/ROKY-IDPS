"""Signature Management routes — Admin controls for IPS patterns."""
from flask import Blueprint, render_template, redirect, url_for, request, flash, jsonify, abort
from flask_login import login_required, current_user
from models.database import db, Signature, SystemLog
import re

signatures_bp = Blueprint("signatures", __name__, url_prefix="/signatures")

@signatures_bp.route("/")
@login_required
def index():

    page = request.args.get('page', 1, type=int)
    search = request.args.get('search', '').strip()
    sev_filter = request.args.get('severity', '')
    status_filter = request.args.get('status', '')
    source_filter = request.args.get('source', '')

    query = Signature.query
    if search:
        query = query.filter(
            Signature.name.ilike(f'%{search}%') |
            Signature.sid.ilike(f'%{search}%') |
            Signature.pattern.ilike(f'%{search}%')
        )
    if sev_filter:
        query = query.filter(Signature.severity == sev_filter)
    if status_filter == 'active':
        query = query.filter(Signature.is_active == True)
    elif status_filter == 'inactive':
        query = query.filter(Signature.is_active == False)
    if source_filter == 'et':
        query = query.filter(Signature.sid.like('ET-%'))
    elif source_filter == 'talos':
        query = query.filter(Signature.sid.like('TALOS-%'))
    elif source_filter == 'custom':
        query = query.filter(
            ~Signature.sid.like('ET-%'),
            ~Signature.sid.like('TALOS-%')
        )

    pagination = query.order_by(Signature.hit_count.desc(), Signature.created_at.desc()).paginate(page=page, per_page=50, error_out=False)

    from utils.stats_cache import get_cached_signature_stats
    # Always load global stats from cache — never run COUNT(*) on 5M-row table
    stats = get_cached_signature_stats()

    if search or sev_filter or status_filter or source_filter:
        # For filtered views: pagination.total already has the filtered count (computed by paginate())
        # Avoid extra .count() queries on the full 5M table
        total_sigs    = pagination.total
        active_sigs   = stats['active_sigs']
        total_hits    = stats['total_hits']
        critical_sigs = stats['critical_sigs']
        et_count      = stats['et_count']
        talos_count   = stats['talos_count']
        custom_count  = stats['custom_count']
    else:
        # Instant load from cache
        total_sigs    = stats['total_sigs']
        active_sigs   = stats['active_sigs']
        total_hits    = stats['total_hits']
        critical_sigs = stats['critical_sigs']
        et_count      = stats['et_count']
        talos_count   = stats['talos_count']
        custom_count  = stats['custom_count']

    return render_template("signatures/index.html",
        signatures=pagination.items,
        pagination=pagination,
        total_sigs=total_sigs,
        active_sigs=active_sigs,
        total_hits=total_hits,
        critical_sigs=critical_sigs,
        search=search,
        sev_filter=sev_filter,
        status_filter=status_filter,
        source_filter=source_filter,
        et_count=et_count,
        talos_count=talos_count,
        custom_count=custom_count,
    )

@signatures_bp.route("/add", methods=["POST"])
@login_required
def add():
    if not current_user.is_admin:
        abort(403)
        
    sid = request.form.get("sid")
    name = request.form.get("name")
    pattern = request.form.get("pattern")
    severity = request.form.get("severity", "medium")
    mitre_id = request.form.get("mitre_id")
    mitre_tactic = request.form.get("mitre_tactic")
    description = request.form.get("description")

    # Basic regex validation
    try:
        re.compile(pattern)
    except re.error:
        flash("Invalid PCAP/Regex pattern format.", "error")
        return redirect(url_for("signatures.index"))

    if Signature.query.filter_by(sid=sid).first():
        flash(f"Signature ID {sid} already exists.", "error")
        return redirect(url_for("signatures.index"))

    new_sig = Signature(
        sid=sid, name=name, pattern=pattern, 
        severity=severity, description=description,
        mitre_id=mitre_id, mitre_tactic=mitre_tactic
    )
    db.session.add(new_sig)
    db.session.add(SystemLog(
        level="WARNING", event="Signature Added",
        details=f"Admin {current_user.username} added new IPS signature: {sid}"
    ))
    db.session.commit()
    from utils.stats_cache import update_cached_stats_delta
    is_active_val = 1 if new_sig.is_active else 0
    is_crit_val = 1 if new_sig.severity == "critical" else 0
    et_val = 1 if sid.startswith("ET-") else 0
    talos_val = 1 if sid.startswith("TALOS-") else 0
    custom_val = 1 if (not et_val and not talos_val) else 0
    update_cached_stats_delta(total=1, active=is_active_val, critical=is_crit_val, et=et_val, talos=talos_val, custom=custom_val)
    
    flash(f"Signature {sid} successfully deployed to the engine.", "success")
    return redirect(url_for("signatures.index"))

@signatures_bp.route("/toggle/<sig_id>")
@login_required
def toggle(sig_id):
    if not current_user.is_admin:
        abort(403)
        
    sig = None
    sig_id_str = str(sig_id).strip()
    if sig_id_str.isdigit():
        sig = db.session.get(Signature, int(sig_id_str))
    if not sig:
        sig = Signature.query.filter_by(sid=sig_id_str).first()
    if not sig:
        sig = Signature.query.filter(Signature.sid.ilike(sig_id_str)).first()
    if not sig:
        sig = Signature.query.filter_by(id=sig_id_str).first()
        
    if not sig:
        abort(404)
        
    sig.is_active = not sig.is_active
    db.session.commit()
    from utils.stats_cache import update_cached_stats_delta
    active_delta = 1 if sig.is_active else -1
    update_cached_stats_delta(active=active_delta)
    
    status = "activated" if sig.is_active else "deactivated"
    flash(f"Signature {sig.sid} has been {status}.", "info")
    return redirect(url_for("signatures.index"))

@signatures_bp.route("/delete/<sig_id>")
@login_required
def delete(sig_id):
    if not current_user.is_admin:
        abort(403)
        
    sig = None
    sig_id_str = str(sig_id).strip()
    if sig_id_str.isdigit():
        sig = db.session.get(Signature, int(sig_id_str))
    if not sig:
        sig = Signature.query.filter_by(sid=sig_id_str).first()
    if not sig:
        sig = Signature.query.filter(Signature.sid.ilike(sig_id_str)).first()
    if not sig:
        sig = Signature.query.filter_by(id=sig_id_str).first()
        
    if not sig:
        abort(404)
        
    sid = sig.sid
    is_active_val = -1 if sig.is_active else 0
    is_crit_val = -1 if sig.severity == "critical" else 0
    et_val = -1 if sid.startswith("ET-") else 0
    talos_val = -1 if sid.startswith("TALOS-") else 0
    custom_val = -1 if (not et_val and not talos_val) else 0
    hit_count_val = -sig.hit_count

    db.session.delete(sig)
    db.session.add(SystemLog(
        level="DANGER", event="Signature Removed",
        details=f"Admin {current_user.username} deleted IPS signature: {sid}"
    ))
    db.session.commit()
    from utils.stats_cache import update_cached_stats_delta
    update_cached_stats_delta(total=-1, active=is_active_val, hits=hit_count_val, critical=is_crit_val, et=et_val, talos=talos_val, custom=custom_val)
    
    flash(f"Signature {sid} removed from the engine.", "warning")
    return redirect(url_for("signatures.index"))
