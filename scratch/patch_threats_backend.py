import os

path = r'c:\Users\asus\Downloads\roky2\routes\threats.py'
with open(path, 'r', encoding='utf-8') as f:
    content = f.read()

# Locate the return render_template
split_marker = '    return render_template('
if split_marker not in content:
    print('Could not find split marker')
else:
    before, after = content.split(split_marker, 1)

    new_logic = '''    # --- 3. Cyber Kill Chain Mapping ---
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

    # Aggregate counts from specific_stats
    for stat in specific_stats:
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
    
    for stat in specific_stats:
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

'''

    new_after = '    return render_template(\n' + after
    new_after = new_after.replace('geo_data=geo_data', 'geo_data=geo_data,\n        kill_chain=kill_chain,\n        mitre_matrix=mitre_matrix,\n        diamond_model=diamond_model')
    
    with open(path, 'w', encoding='utf-8') as f:
        f.write(before + new_logic + new_after)
    
    print('Successfully injected backend logic.')
