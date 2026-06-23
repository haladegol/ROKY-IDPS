import re

FILE_PATH = r"C:\Users\asus\Downloads\roky2\routes\dashboard.py"
with open(FILE_PATH, "r", encoding="utf-8") as f:
    content = f.read()

# 1. Replace _severity function
new_severity = """                def _severity(lo):
                    # Critical (9.0 - 10.0) -> WebAttack, Infiltration
                    if ('infilter' in lo or 'infiltration' in lo
                            or 'sql injection' in lo or 'heartbleed' in lo
                            or 'shellshock' in lo or 'ransomware' in lo
                            or 'web attack' in lo or 'xss' in lo):
                        return 'critical'
                    # High (7.0 - 8.9) -> Botnet, BruteForce
                    if ('bot' in lo or 'brute' in lo or 'ftp-' in lo or 'ssh-' in lo):
                        return 'high'
                    # Medium (4.0 - 6.9) -> DoS, DDoS, PortScan
                    if ('ddos' in lo or 'dos' in lo or 'loic' in lo or 'hoic' in lo 
                            or 'hulk' in lo or 'goldeneye' in lo or 'slowhttp' in lo 
                            or 'slowloris' in lo or 'flood' in lo 
                            or 'portscan' in lo or 'port scan' in lo or 'scan' in lo):
                        return 'medium'
                    # Low (0.1 - 3.9) -> Unknown, Noise, Other
                    if 'probe' in lo or 'noise' in lo:
                        return 'low'
                    return 'low'  # Default unknown to low to ensure distribution"""

content = re.sub(r"                def _severity\(lo\):.*?                    return 'high'  # default unknown attacks to high", new_severity, content, flags=re.DOTALL)

# 2. Replace ROKY_ATTACKS
new_attacks = """                    ROKY_ATTACKS = {
                        # DoS / DDoS (MEDIUM)
                        'DoS-Hulk':          {'cvss': 6.5, 'sev': 'medium',   'file_labels': ['dos attacks-hulk']},
                        'DoS-GoldenEye':     {'cvss': 6.5, 'sev': 'medium',   'file_labels': ['dos attacks-goldeneye']},
                        'DoS-Slowloris':     {'cvss': 6.5, 'sev': 'medium',   'file_labels': ['dos attacks-slowloris']},
                        'DoS-SlowHTTPTest':  {'cvss': 6.5, 'sev': 'medium',   'file_labels': ['dos attacks-slowhttptest']},
                        'DDoS-LOIC-HTTP':    {'cvss': 6.5, 'sev': 'medium',   'file_labels': ['ddos attacks-loic-http']},
                        'DDoS-LOIC-UDP':     {'cvss': 6.5, 'sev': 'medium',   'file_labels': ['ddos attack-loic-udp']},
                        'DDoS-HOIC':         {'cvss': 6.5, 'sev': 'medium',   'file_labels': ['ddos attack-hoic']},
                        # Botnet (HIGH)
                        'Botnet-Ares':           {'cvss': 7.5, 'sev': 'high', 'file_labels': ['bot', 'botnet-ares']},
                        # Infiltration (CRITICAL)
                        'Infiltration-Dropbox':  {'cvss': 9.5, 'sev': 'critical', 'file_labels': ['infilteration', 'infiltration-dropbox', 'infiltration']},
                        'Infiltration-CoolDisk': {'cvss': 9.5, 'sev': 'critical', 'file_labels': ['infiltration-cooldisk']},
                        # Web Attacks (CRITICAL)
                        'SQL-Injection':         {'cvss': 9.8, 'sev': 'critical', 'file_labels': ['sql injection']},
                        'XSS':                   {'cvss': 9.5, 'sev': 'critical', 'file_labels': ['brute force -xss', 'xss', 'web attack - xss']},
                        'Brute-Force-Web':       {'cvss': 9.2, 'sev': 'critical', 'file_labels': ['brute force -web', 'brute-force-web', 'web bruteforce']},
                        # Brute Force (HIGH)
                        'FTP-BruteForce':        {'cvss': 7.5, 'sev': 'high',     'file_labels': ['ftp-bruteforce', 'ftp bruteforce']},
                        'SSH-BruteForce':        {'cvss': 7.5, 'sev': 'high',     'file_labels': ['ssh-bruteforce', 'ssh bruteforce']},
                    }"""

content = re.sub(r"                    ROKY_ATTACKS = \{.*?'SSH-BruteForce':\s+\{'cvss': 8\.1, 'sev': 'high',\s+'file_labels': \['ssh-bruteforce', 'ssh bruteforce'\]\},\n                    \}", new_attacks, content, flags=re.DOTALL)

with open(FILE_PATH, "w", encoding="utf-8") as f:
    f.write(content)

print("Patched severity distribution in dashboard.py!")
