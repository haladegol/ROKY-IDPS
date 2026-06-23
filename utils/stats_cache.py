import json
import os
import sqlite3

CACHE_FILE = 'static/logs/signature_counts.json'

def get_cached_signature_stats():
    os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, 'r') as f:
                data = json.load(f)
                required = ['total_sigs', 'active_sigs', 'total_hits', 'critical_sigs', 'et_count', 'talos_count', 'custom_count']
                if all(k in data for k in required):
                    return data
        except Exception:
            pass
    return recache_signature_stats()

def recache_signature_stats():
    os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
    try:
        conn = sqlite3.connect('hades_secure.db')
        cursor = conn.cursor()
        cursor.execute('SELECT COUNT(*) FROM signatures')
        total_sigs = cursor.fetchone()[0]
        cursor.execute('SELECT COUNT(*) FROM signatures WHERE is_active = 1')
        active_sigs = cursor.fetchone()[0]
        cursor.execute('SELECT SUM(hit_count) FROM signatures')
        total_hits = cursor.fetchone()[0] or 0
        cursor.execute('SELECT COUNT(*) FROM signatures WHERE severity = \'critical\'')
        critical_sigs = cursor.fetchone()[0]
        cursor.execute('SELECT COUNT(*) FROM signatures WHERE sid LIKE \'ET-%\'')
        et_count = cursor.fetchone()[0]
        cursor.execute('SELECT COUNT(*) FROM signatures WHERE sid LIKE \'TALOS-%\'')
        talos_count = cursor.fetchone()[0]
        cursor.execute('SELECT COUNT(*) FROM signatures WHERE sid NOT LIKE \'ET-%\' AND sid NOT LIKE \'TALOS-%\'')
        custom_count = cursor.fetchone()[0]
        conn.close()
        
        stats = {
            'total_sigs': total_sigs,
            'active_sigs': active_sigs,
            'total_hits': total_hits,
            'critical_sigs': critical_sigs,
            'et_count': et_count,
            'talos_count': talos_count,
            'custom_count': custom_count
        }
        with open(CACHE_FILE, 'w') as f:
            json.dump(stats, f)
        return stats
    except Exception as e:
        print('Error during recache:', e)
        return {
            'total_sigs': 0, 'active_sigs': 0, 'total_hits': 0, 'critical_sigs': 0,
            'et_count': 0, 'talos_count': 0, 'custom_count': 0
        }

def update_cached_stats_delta(total=0, active=0, hits=0, critical=0, et=0, talos=0, custom=0):
    stats = get_cached_signature_stats()
    stats['total_sigs'] = max(0, stats.get('total_sigs', 0) + total)
    stats['active_sigs'] = max(0, stats.get('active_sigs', 0) + active)
    stats['total_hits'] = max(0, stats.get('total_hits', 0) + hits)
    stats['critical_sigs'] = max(0, stats.get('critical_sigs', 0) + critical)
    stats['et_count'] = max(0, stats.get('et_count', 0) + et)
    stats['talos_count'] = max(0, stats.get('talos_count', 0) + talos)
    stats['custom_count'] = max(0, stats.get('custom_count', 0) + custom)
    try:
        with open(CACHE_FILE, 'w') as f:
            json.dump(stats, f)
    except Exception as e:
        print('Error updating cache delta:', e)
    return stats
