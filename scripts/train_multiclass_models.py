import sys
sys.path.append('.')

from models.ml.stage2_multiclass import Stage2MulticlassFallback
from models.ml.stage3_specific import Stage3SpecificClassifiers

def train_all():
    print("Initializing training for Stage 2 (Multiclass)...")
    s2 = Stage2MulticlassFallback()
    s2.train('data/cic_ids_2018_full_multiclass_local.csv')
    print("Stage 2 metrics:", s2.get_performance_metrics())
    
    print("\nInitializing training for Stage 3 (Specific)...")
    s3 = Stage3SpecificClassifiers()
    s3.train('data/cic_ids_2018_full_multiclass_local.csv')
    print("Stage 3 metrics:", s3.get_performance_metrics())

if __name__ == '__main__':
    train_all()
