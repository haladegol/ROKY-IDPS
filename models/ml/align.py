import numpy as np
import pandas as pd

def align_X_to_model(X, model):
    """
    Dynamically aligns the features of X (DataFrame) to match exactly what the trained `model` expects.
    This prevents 'X has M features, but RandomForestClassifier is expecting N features' errors.
    """
    if not hasattr(X, 'columns'):
        return X  # Already an array or not a dataframe
        
    if not hasattr(model, 'n_features_in_') or not hasattr(model, 'feature_names_in_'):
        return X.values
        
    expected_n = model.n_features_in_
    
    # Fast path: already perfectly aligned
    if X.shape[1] == expected_n and list(X.columns) == list(model.feature_names_in_):
        return X.values
        
    trained_features = list(model.feature_names_in_)
    X_arr = X.values
    # Strip spaces from column names to gracefully handle malformed CSV headers like ' Label '
    X_cols = [str(c).strip() for c in X.columns]
    col_idx = {c: i for i, c in enumerate(X_cols)}
    
    aligned = np.zeros((len(X), len(trained_features)), dtype=np.float64)
    for j, fname in enumerate(trained_features):
        fname_clean = fname.strip()
        if fname_clean in col_idx:
            aligned[:, j] = X_arr[:, col_idx[fname_clean]]
        else:
            alt1 = fname_clean.replace(' ', '_')
            if alt1 in col_idx:
                aligned[:, j] = X_arr[:, col_idx[alt1]]
            else:
                alt2 = fname_clean.replace('_', ' ')
                if alt2 in col_idx:
                    aligned[:, j] = X_arr[:, col_idx[alt2]]
                    
    return aligned
