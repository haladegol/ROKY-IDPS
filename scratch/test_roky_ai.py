from core.ai_engine import RokyMLBehavioralEngine
from scapy.all import IP, TCP, Raw

def generate_normal_traffic():
    """Generate 50 simulated normal HTTP GET requests."""
    packets = []
    import random
    for _ in range(100):
        # Add random noise to packet size to prevent degenerate zero-variance trees
        noise = b'A' * random.randint(1, 40)
        pkt = IP(src="192.168.1.50", dst="10.0.0.5") / TCP(dport=80, flags="PA") / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n" + noise)
        packets.append(pkt)
    return packets

def generate_anomalous_packet():
    """Generate a highly obfuscated, large zero-day payload packet."""
    import os
    # Simulated packed/encrypted malware payload (high entropy, large size, unusual flags)
    malicious_payload = os.urandom(1024) 
    pkt = IP(src="203.0.113.42", dst="10.0.0.5") / TCP(dport=443, flags="S") / Raw(load=malicious_payload)
    return pkt

def main():
    print("=== ROKY Behavioral ML Engine Simulation ===")
    
    # 1. Initialize Engine
    engine = RokyMLBehavioralEngine(contamination=0.02)
    print("[+] Initialized Isolation Forest ML Engine.")
    
    # 2. Train on Baseline
    print("[*] Generating baseline normal traffic...")
    normal_traffic = generate_normal_traffic()
    
    print("[*] Training ML model on baseline...")
    trained_count = engine.train(normal_traffic)
    print(f"[+] Successfully trained on {trained_count} normal packets.")
    
    # 3. Test Normal Packet
    test_normal = normal_traffic[0]
    is_anomaly = engine.predict(test_normal)
    print(f"[-] Testing Normal Packet -> Anomalous? {is_anomaly} (Expected: False)")
    
    # 4. Test Zero-Day Packet
    test_malicious = generate_anomalous_packet()
    is_anomaly = engine.predict(test_malicious)
    print(f"[!] Testing Zero-Day Malicious Packet -> Anomalous? {is_anomaly} (Expected: True)")
    
    if is_anomaly:
        print("\n[OK] SUCCESS: ROKY ML Engine successfully detected the zero-day anomaly based on behavioral heuristics!")
    else:
        print("\n[FAIL] FAILURE: ROKY ML Engine failed to detect the anomaly.")

if __name__ == "__main__":
    main()
