import os
import urllib.request
import urllib.parse
import csv

# Using the official UNB AWS S3 Bucket
S3_BASE = 'https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/'

FILES = [
    'Processed Traffic Data for ML Algorithms/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv',     # Bot
    'Processed Traffic Data for ML Algorithms/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv',     # DoS
    'Processed Traffic Data for ML Algorithms/Friday-23-02-2018_TrafficForML_CICFlowMeter.csv',     # Web Attacks
    'Processed Traffic Data for ML Algorithms/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv',   # Infiltration
    'Processed Traffic Data for ML Algorithms/Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv',   # DoS
    'Processed Traffic Data for ML Algorithms/Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv',   # Web Attacks
    'Processed Traffic Data for ML Algorithms/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv',  # Brute Force
    'Processed Traffic Data for ML Algorithms/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv',  # DDoS
    'Processed Traffic Data for ML Algorithms/Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv'   # Infiltration
]
# Excluded Thuesday-20-02-2018 due to size (3.8GB) and because other files cover the classes

OUTPUT_FILE = 'data/cic_ids_2018_full_multiclass.csv'

# Limits per file
MAX_BENIGN_PER_FILE = 5000
MAX_ANOMALY_PER_FILE = 10000

def download_sample():
    os.makedirs('data', exist_ok=True)
    os.makedirs('scripts', exist_ok=True)
    header_written = False
    
    total_written = 0
    with open(OUTPUT_FILE, 'w', newline='', encoding='utf-8') as out_f:
        writer = csv.writer(out_f)
        
        for file in FILES:
            print(f"Streaming {file}...")
            url = S3_BASE + urllib.parse.quote(file)
            
            req = urllib.request.Request(url)
            try:
                with urllib.request.urlopen(req) as response:
                    # Read header
                    header_line = response.readline().decode('utf-8', errors='ignore').strip()
                    if not header_written:
                        writer.writerow(header_line.split(','))
                        header_written = True
                        
                    benign_count = 0
                    anomaly_count = 0
                    
                    for line_bytes in response:
                        line = line_bytes.decode('utf-8', errors='ignore').strip()
                        if not line:
                            continue
                            
                        row = line.split(',')
                        if len(row) < 80: # Ensure valid row
                            continue
                            
                        label = row[-1].strip()
                        
                        if label.lower() == 'label' or 'inf' in line.lower() or 'nan' in line.lower():
                            continue # skip invalid/header rows mid-file
                            
                        if label == 'Benign':
                            if benign_count < MAX_BENIGN_PER_FILE:
                                writer.writerow(row)
                                benign_count += 1
                                total_written += 1
                        else:
                            if anomaly_count < MAX_ANOMALY_PER_FILE:
                                writer.writerow(row)
                                anomaly_count += 1
                                total_written += 1
                                
                        if benign_count >= MAX_BENIGN_PER_FILE and anomaly_count >= MAX_ANOMALY_PER_FILE:
                            break # Move to next file
                            
            except Exception as e:
                print(f"Failed to process {file}: {e}")
                
            print(f"-> Finished {file}. Total rows so far: {total_written}")

if __name__ == '__main__':
    download_sample()
    print("Download and sampling complete.")
