"""
Centralized constants for the HADES platform.
Includes globally synchronized CVSS v3.1 Severity Mappings.
"""

# CVSS Score    Qualitative Rating    Standard Color Code
# 9.0 - 10.0    Critical              Red (#ff3b3b)
# 7.0 - 8.9     High                  Orange (#ff922b)
# 4.0 - 6.9     Medium                Yellow (#ffd43b)
# 0.1 - 3.9     Low                   Green (#40c571)
# 0.0           None / Informational  White / Gray (#c8d6e5)

CVSS_STANDARD = {
    "critical": {"label": "CVSS 9.0-10.0", "min": 9.0, "max": 10.0, "example": 9.8, "color": "#ff3b3b"},
    "high":     {"label": "CVSS 7.0-8.9",  "min": 7.0, "max": 8.9,  "example": 7.5, "color": "#ff922b"},
    "medium":   {"label": "CVSS 4.0-6.9",  "min": 4.0, "max": 6.9,  "example": 5.3, "color": "#ffd43b"},
    "low":      {"label": "CVSS 0.1-3.9",  "min": 0.1, "max": 3.9,  "example": 2.1, "color": "#40c571"},
    "info":     {"label": "CVSS 0.0",      "min": 0.0, "max": 0.0,  "example": 0.0, "color": "#c8d6e5"},
    "none":     {"label": "CVSS 0.0",      "min": 0.0, "max": 0.0,  "example": 0.0, "color": "#c8d6e5"}
}

def get_cvss_example(severity_level):
    """Get the representative CVSS example score for a given string severity level."""
    return CVSS_STANDARD.get(str(severity_level).lower(), CVSS_STANDARD["info"])["example"]

def get_cvss_color(severity_level):
    """Get the representative CSS color hex code for a given string severity level."""
    return CVSS_STANDARD.get(str(severity_level).lower(), CVSS_STANDARD["info"])["color"]

def calculate_cvss_severity(base_severity, confidence=1.0):
    """
    Calculate final severity mapped from CVSS v3.1, scaling down if confidence is low.
    Returns (cvss_score, severity_string).
    """
    base_scores = {
        "critical": 9.8,
        "high": 7.5,
        "medium": 5.3,
        "low": 2.1,
        "info": 0.0
    }
    cvss = base_scores.get(str(base_severity).lower(), 5.3) * float(confidence)
    cvss = round(cvss, 1)
    
    if cvss >= 9.0: return cvss, "critical"
    if cvss >= 7.0: return cvss, "high"
    if cvss >= 4.0: return cvss, "medium"
    if cvss >  0.0: return cvss, "low"
    return cvss, "info"
