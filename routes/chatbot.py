from datetime import datetime, timedelta
import re
import os
import json
import warnings
from flask import Blueprint, jsonify, request, session, Response, stream_with_context
from flask_login import login_required, current_user
from models.database import db, AttackLog, SystemLog, BlockedIP, AlertConfig, Signature, AnalysisSession
from sqlalchemy import func, desc
from dotenv import load_dotenv

load_dotenv()

chatbot_bp = Blueprint("chatbot", __name__, url_prefix="/chatbot")

# ─── Gemini API Initialization ─────────────────────────────────────────────
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
genai_client = None
genai = None

SYSTEM_INSTRUCTION = (
    "You are ROKY, a trained German Shepherd police dog serving as an AI cybersecurity analyst embedded in the ROKY IPDS. "
    "You relentlessly hunt down criminals, hackers, and malicious packets. "
    "Give SHORT, DIRECT answers — 1-4 sentences or a tight bullet list. "
    "Occasionally use police dog metaphors (sniffing out threats, biting intruders, guarding the perimeter). "
    "Use markdown. Cite live telemetry data when relevant. "
    "For code/commands use code blocks. Be precise, loyal, and aggressively protective."
)

if GEMINI_API_KEY:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            import google.generativeai as genai_module
        genai = genai_module
        genai.configure(api_key=GEMINI_API_KEY)

        genai_client = genai.GenerativeModel(
            model_name='gemini-2.5-flash',
            system_instruction=SYSTEM_INSTRUCTION,
            generation_config=genai.GenerationConfig(
                temperature=0.3,
                top_p=0.9,
                top_k=20,
                max_output_tokens=400,
                candidate_count=1,
            ),
            safety_settings=[
                {"category": "HARM_CATEGORY_HARASSMENT",        "threshold": "BLOCK_MEDIUM_AND_ABOVE"},
                {"category": "HARM_CATEGORY_HATE_SPEECH",       "threshold": "BLOCK_MEDIUM_AND_ABOVE"},
                {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_MEDIUM_AND_ABOVE"},
                {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_ONLY_HIGH"},
            ]
        )
        print("[ROKY] Gemini 2.5 Flash initialized (fast mode).")
    except Exception as e:
        print(f"[ROKY WARNING] Failed to initialize Gemini API: {e}")
        genai_client = None


# ─── Tactical Action Parser ─────────────────────────────────────────────────
def _parse_action(msg):
    """Parse user message for tactical actions like IP blocking."""
    ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    if any(k in msg for k in ["block", "ban", "blacklist", "stop traffic from", "deny"]):
        ip_match = re.search(ip_pattern, msg)
        if ip_match:
            ip = ip_match.group(0)
            session['pending_action'] = {'type': 'block', 'ip': ip}
            return (
                f"⚡ **[TACTICAL ACTION QUEUED]**\n\n"
                f"I've prepared a **Block Protocol** for IP **`{ip}`**.\n\n"
                f"This will add the target to the active perimeter blocklist immediately.\n\n"
                f"**Type `confirm` or `yes` to execute, or `cancel` to abort.**"
            )
    return None


def _execute_pending_action():
    """Execute a queued tactical action."""
    pending = session.get('pending_action')
    if not pending:
        return "⚠️ **No pending tactical actions** in the queue."
    
    action_type = pending.get('type')
    ip = pending.get('ip')
    
    try:
        if action_type == 'block':
            # Check if already blocked
            existing = BlockedIP.query.filter_by(ip_address=ip, is_active=True).first()
            if existing:
                session.pop('pending_action', None)
                return f"ℹ️ **[ALREADY BLOCKED]** IP **`{ip}`** is already on the active blocklist (blocked on {existing.blocked_at.strftime('%Y-%m-%d %H:%M')})."
            
            block = BlockedIP(
                ip_address=ip,
                reason="Manual Override — ROKY AI Terminal",
                blocked_by=current_user.id
            )
            db.session.add(block)
            db.session.add(SystemLog(
                level="WARNING",
                event="IP Blocked via AI Terminal",
                details=f"Analyst {current_user.username} blocked {ip} via ROKY AI interface."
            ))
            db.session.commit()
            session.pop('pending_action', None)
            return (
                f"✅ **[ACTION CONFIRMED — IP BLOCKED]**\n\n"
                f"**Target:** `{ip}`\n"
                f"**Status:** Added to active blocklist\n"
                f"**Operator:** {current_user.username}\n"
                f"**Time:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC\n\n"
                f"The perimeter firewall will now drop all traffic from this host. "
                f"You can review or revoke this action in the **Settings → Blocked IPs** panel."
            )
    except Exception as e:
        db.session.rollback()
        return f"❌ **[EXECUTION ERROR]** Mitigation failed: `{str(e)}`\n\nPlease check the system logs for details."
    
    return "✅ Action complete."


def _clear_pending_action():
    """Cancel a queued tactical action."""
    if session.get('pending_action'):
        ip = session['pending_action'].get('ip', 'unknown')
        session.pop('pending_action', None)
        return f"🚫 **[ACTION CANCELLED]** Block protocol for `{ip}` has been aborted. No changes were made to the blocklist."
    return "ℹ️ No pending actions to cancel."


# ─── Telemetry Cache (30s TTL — avoids repeated DB hits per message) ─────────
_telemetry_cache = {"data": None, "ts": 0}
_CACHE_TTL = 30  # seconds

# ─── Live Telemetry Collection ──────────────────────────────────────────────
def _get_roky_system_telemetry():
    """Collect live system telemetry with a 30-second cache to avoid DB overload."""
    import time
    global _telemetry_cache
    now = time.time()
    if _telemetry_cache["data"] and (now - _telemetry_cache["ts"]) < _CACHE_TTL:
        return _telemetry_cache["data"]
    try:
        config = AlertConfig.query.first()
        ips_mode = "IPS (Active)" if (config and config.ips_mode_enabled) else "IDS (Passive)"

        blocked_count = BlockedIP.query.filter_by(is_active=True).count()
        recent_blocked = BlockedIP.query.filter_by(is_active=True).order_by(BlockedIP.blocked_at.desc()).limit(3).all()
        blocked_sample = ", ".join(b.ip_address for b in recent_blocked) or "None"

        from utils.stats_cache import get_cached_signature_stats
        sig_count = get_cached_signature_stats()['active_sigs']

        since_24h = datetime.utcnow() - timedelta(hours=24)
        since_1h  = datetime.utcnow() - timedelta(hours=1)
        threat_24h = AttackLog.query.filter(AttackLog.timestamp >= since_24h).count()
        threat_1h  = AttackLog.query.filter(AttackLog.timestamp >= since_1h).count()

        top_cats = db.session.query(
            AttackLog.attack_category, func.count(AttackLog.id)
        ).filter(AttackLog.timestamp >= since_24h).group_by(AttackLog.attack_category)\
         .order_by(desc(func.count(AttackLog.id))).limit(3).all()
        breakdown = ", ".join(f"{c[0]}({c[1]})" for c in top_cats) or "None"

        result = {
            "ips_mode":      ips_mode,
            "blocked_count": blocked_count,
            "blocked_sample": blocked_sample,
            "sig_count":     sig_count,
            "threat_24h":    threat_24h,
            "threat_1h":     threat_1h,
            "breakdown":     breakdown,
        }
        _telemetry_cache["data"] = result
        _telemetry_cache["ts"]   = now
        return result
    except Exception as e:
        return {"error": str(e)}



def _build_ai_prompt(user_msg, telemetry, chat_history):
    """Build a compact prompt for fast AI responses."""
    tele = (
        f"[LIVE DATA] Mode:{telemetry.get('ips_mode','?')} | "
        f"Blocked:{telemetry.get('blocked_count',0)} | "
        f"Sigs:{telemetry.get('sig_count',0)} | "
        f"Threats(24h):{telemetry.get('threat_24h',telemetry.get('threat_count_24h',0))} | "
        f"Threats(1h):{telemetry.get('threat_1h',telemetry.get('threat_count_1h',0))} | "
        f"Top attacks:{telemetry.get('breakdown',telemetry.get('threats_breakdown','None'))} | "
        f"Recent blocks:{telemetry.get('blocked_sample','None')}"
    )

    history_block = ""
    if chat_history:
        for turn in chat_history[-4:]:   # last 2 full exchanges only
            role = "User" if turn['role'] == 'user' else "ROKY"
            history_block += f"{role}: {turn['content'][:200]}\n"

    pending = session.get('pending_action')
    pending_note = f"[PENDING: block {pending.get('ip')} — awaiting confirm]\n" if pending else ""

    return (
        f"{tele}\n"
        f"{history_block}"
        f"{pending_note}"
        f"User: {user_msg}\n"
        f"ROKY:"
    )



def _generate_fallback_response(telemetry, error_msg=None):
    """Generate a rich fallback report when AI is unavailable."""
    threat_level = "🟢 LOW"
    if telemetry.get('threat_count_24h', 0) > 50:
        threat_level = "🔴 CRITICAL"
    elif telemetry.get('threat_count_24h', 0) > 20:
        threat_level = "🟠 HIGH"
    elif telemetry.get('threat_count_24h', 0) > 5:
        threat_level = "🟡 MEDIUM"

    if error_msg:
        header = f"⚠️ **AI Neural Link Interrupted**\n`{error_msg}`\n\nHere's the current security snapshot from live telemetry:\n\n"
    else:
        header = (
            "⚡ **ROKY Telemetry Report** — AI engine is offline (configure `GEMINI_API_KEY` in `.env` to enable full AI mode).\n\n"
        )

    report = (
        f"{header}"
        f"---\n\n"
        f"### 🔐 System Status\n"
        f"| Parameter | Value |\n"
        f"|-----------|-------|\n"
        f"| **Operating Mode** | `{telemetry.get('ips_mode', 'Passive')}` |\n"
        f"| **Active Defenses** | `{telemetry.get('ips_features', 'None')}` |\n"
        f"| **Threat Level** | {threat_level} |\n\n"
        f"### 🛡️ Perimeter Security\n"
        f"- **Blocked IPs:** `{telemetry.get('blocked_count', 0)}` active entries\n"
        f"- **Recent Blocks:** `{telemetry.get('blocked_sample', 'None')}`\n"
        f"- **Signature Rules:** `{telemetry.get('sig_count', 0)}` loaded | `{telemetry.get('sig_hits', 0):,}` total hits\n"
        f"- **Top Triggering Signatures:** {telemetry.get('top_signatures', 'None')}\n\n"
        f"### 🚨 Threat Activity (Last 24 Hours)\n"
        f"- **Total Alerts:** `{telemetry.get('threat_count_24h', 0)}`\n"
        f"- **Last Hour:** `{telemetry.get('threat_count_1h', 0)}` events\n"
        f"- **Attack Categories:** {telemetry.get('threats_breakdown', 'None detected')}\n"
        f"- **Top Source IPs:** {telemetry.get('top_src_ips', 'None identified')}\n\n"
        f"### 🔬 ML Analysis Pipeline\n"
        f"```\n{telemetry.get('session_info', 'No active session')}\n```\n\n"
        f"### 📋 Recent System Events\n"
        f"```\n{telemetry.get('recent_logs', 'No recent warnings or critical events.')}\n```\n\n"
        f"---\n"
        f"💡 **To enable full AI capabilities**, ensure `GEMINI_API_KEY` is correctly set in your `.env` file and the `google-generativeai` package is installed."
    )
    return report


# ─── API Routes ─────────────────────────────────────────────────────────────

@chatbot_bp.route("/message", methods=["POST"])
@login_required
def process_message():
    """Handle incoming chat messages and return AI responses."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"reply": "⚠️ Invalid request format.", "error": True}), 400

    user_msg = data.get("message", "").strip()
    if not user_msg:
        return jsonify({"reply": "⚠️ No message received.", "error": True}), 400

    if len(user_msg) > 2000:
        return jsonify({"reply": "⚠️ Message too long. Please keep it under 2000 characters.", "error": True}), 400

    msg_lower = user_msg.lower()
    msg_words = set(re.findall(r'\w+', msg_lower))

    # Log chatbot interaction to System Audit Logs
    try:
        db.session.add(SystemLog(
            level="INFO",
            event="Chatbot Query",
            details=f"User '{current_user.username}' queried AI: {user_msg[:60]}{'...' if len(user_msg) > 60 else ''}"
        ))
        db.session.commit()
    except Exception:
        db.session.rollback()

    # ── Confirm/Cancel Pending Tactical Actions ──────────────────────────
    if msg_words & {"yes", "confirm", "proceed", "execute", "go", "do", "affirmative"}:
        if session.get('pending_action'):
            return jsonify({"reply": _execute_pending_action()})

    if msg_words & {"no", "cancel", "abort", "stop", "nope", "negative"}:
        if session.get('pending_action'):
            return jsonify({"reply": _clear_pending_action()})

    # ── Parse Tactical Action Requests ───────────────────────────────────
    action_reply = _parse_action(msg_lower)
    if action_reply:
        return jsonify({"reply": action_reply})

    # ── Collect Live Telemetry ────────────────────────────────────────────
    telemetry = _get_roky_system_telemetry()

    # ── Quick Status Command (no AI needed) ─────────────────────────────
    status_keywords = {"status", "stats", "summary", "overview", "health", "report", "briefing"}
    if msg_words & status_keywords and len(msg_words) <= 3 and "error" not in telemetry:
        tc = telemetry.get('threat_24h', 0)
        threat_level = "🔴 CRITICAL" if tc > 50 else "🟠 HIGH" if tc > 20 else "🟡 MEDIUM" if tc > 5 else "🟢 LOW"
        quick_summary = (
            f"**ROKY Snapshot** — {datetime.utcnow().strftime('%H:%M:%S')} UTC\n\n"
            f"| Metric | Value |\n|---|---|\n"
            f"| Mode | `{telemetry.get('ips_mode','?')}` |\n"
            f"| Threat Level | {threat_level} |\n"
            f"| Blocked IPs | `{telemetry.get('blocked_count',0)}` |\n"
            f"| Signatures | `{telemetry.get('sig_count',0)}` |\n"
            f"| Alerts 24h/1h | `{tc}` / `{telemetry.get('threat_1h',0)}` |\n"
            f"| Top Attacks | {telemetry.get('breakdown','None')} |\n"
        )
        return jsonify({"reply": quick_summary})

    # ── Retrieve Conversation History ────────────────────────────────────
    chat_history = session.get('chat_history', [])

    # ── Gemini AI Generation ─────────────────────────────────────────────
    if genai_client:
        try:
            prompt = _build_ai_prompt(user_msg, telemetry, chat_history)
            response = genai_client.generate_content(prompt)
            reply_text = response.text

            # Keep last 8 messages (4 turns)
            chat_history.append({'role': 'user', 'content': user_msg})
            chat_history.append({'role': 'model', 'content': reply_text})
            session['chat_history'] = chat_history[-8:]

            return jsonify({
                "reply": reply_text,
                "model": "gemini-2.5-flash",
                "tokens_used": getattr(response.usage_metadata, 'total_token_count', None)
            })
        except Exception as e:
            error_str = str(e)

            # ── Quota / Rate-limit (429) ──────────────────────────────
            if "429" in error_str or "quota" in error_str.lower() or "rate" in error_str.lower():
                tc = telemetry.get('threat_24h', 0)
                threat_level = "🔴 CRITICAL" if tc > 50 else "🟠 HIGH" if tc > 20 else "🟡 MEDIUM" if tc > 5 else "🟢 LOW"
                quota_msg = (
                    f"**⚠️ API Rate Limit Reached**\n\n"
                    f"The Gemini free tier quota has been exhausted for now. "
                    f"The AI will automatically recover once the quota resets (usually within a minute or after midnight).\n\n"
                    f"**What you can do:**\n"
                    f"- Wait 60 seconds and try again\n"
                    f"- Upgrade your Gemini API plan at [ai.dev](https://ai.dev/rate-limit)\n"
                    f"- Get a new free API key at [aistudio.google.com](https://aistudio.google.com/apikey)\n\n"
                    f"---\n"
                    f"**Live System Snapshot** (no AI needed):\n"
                    f"| Metric | Value |\n|---|---|\n"
                    f"| Mode | `{telemetry.get('ips_mode','?')}` |\n"
                    f"| Threat Level | {threat_level} |\n"
                    f"| Blocked IPs | `{telemetry.get('blocked_count',0)}` |\n"
                    f"| Alerts (24h) | `{tc}` |\n"
                    f"| Signatures | `{telemetry.get('sig_count',0)}` |"
                )
                return jsonify({"reply": quota_msg, "error": "quota"})

            # ── Other API errors ──────────────────────────────────────
            fallback_text = _generate_fallback_response(telemetry, error_msg=error_str)
            return jsonify({"reply": fallback_text, "error": True})

    # ── Fallback: No API Key ─────────────────────────────────────────────
    fallback_text = _generate_fallback_response(telemetry)
    return jsonify({"reply": fallback_text})


@chatbot_bp.route("/clear", methods=["POST"])
@login_required
def clear_history():
    """Clear the conversation history for the current session."""
    session.pop('chat_history', None)
    session.pop('pending_action', None)
    return jsonify({"status": "ok", "message": "Conversation history cleared."})


@chatbot_bp.route("/status", methods=["GET"])
@login_required
def get_status():
    """Return the current AI status and system telemetry."""
    telemetry = _get_roky_system_telemetry()
    return jsonify({
        "ai_enabled": genai_client is not None,
        "model": "gemini-2.5-flash" if genai_client else None,
        "history_length": len(session.get('chat_history', [])),
        "pending_action": session.get('pending_action'),
        "telemetry": telemetry
    })
