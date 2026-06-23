import os
import csv
import glob

UPLOADS_DIR = r"C:\Users\asus\Downloads\hades2\uploads"
OUTPUT_FILE = r"C:\Users\asus\Downloads\hades2\data\cic_ids_2018_full_multiclass_local.csv"

# Pick one set of uploaded files (they are duplicated). We'll look for files with a specific prefix
# or just take unique bases.
all_files = glob.glob(os.path.join(UPLOADS_DIR, "*TrafficForML_CICFlowMeter.csv"))
unique_bases = {}
for f in all_files:
    basename = os.path.basename(f)
    # The prefix is like 3_20260429_234406_Friday-02-03-2018_TrafficForML_CICFlowMeter.csv
    # We want to extract the "day" part
    parts = basename.split('_')
    if len(parts) >= 4:
        day_part = parts[3] # e.g., Friday-02-03-2018
        if day_part not in unique_bases:
            unique_bases[day_part] = f

print(f"Found {len(unique_bases)} unique day files locally.")

# We will sample 20,000 normal and 50,000 anomalies per file to keep it fast but extremely comprehensive
MAX_BENIGN_PER_FILE = 20000
MAX_ANOMALY_PER_FILE = 50000

def sample_local():
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    header_written = False
    
    total_written = 0
    with open(OUTPUT_FILE, 'w', newline='', encoding='utf-8') as out_f:
        writer = csv.writer(out_f)
        
        for day, filepath in unique_bases.items():
            print(f"Processing local file: {day}...")
            
            try:
                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    # Read header
                    header_line = f.readline().strip()
                    if not header_written:
                        writer.writerow(header_line.split(','))
                        header_written = True
                        
                    benign_count = 0
                    anomaly_count = 0
                    
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                            
                        row = line.split(',')
                        if len(row) < 80:
                            continue
                            
                        label = row[-1].strip()
                        
                        if label.lower() == 'label' or 'inf' in line.lower() or 'nan' in line.lower():
                            continue
                            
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
                            break
                            
            except Exception as e:
                print(f"Failed to process {day}: {e}")
                
            print(f"-> Finished {day}. Total rows so far: {total_written}")

if __name__ == '__main__':
    sample_local()
    print("Local sampling complete.")
