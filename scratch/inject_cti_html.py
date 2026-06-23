import os

path = r'c:\Users\asus\Downloads\roky2\templates\threats.html'
with open(path, 'r', encoding='utf-8') as f:
    content = f.read()

injection = '''
<!-- --- ADVANCED CTI FRAMEWORKS --- -->

<!-- 1. Cyber Kill Chain -->
<div class="charts-row">
    <div class="chart-card wide">
        <div class="chart-header">
            <h3>Cyber Kill Chain</h3>
            <div class="chart-badge severity">Campaign Lifecycle</div>
        </div>
        <div class="chart-body kill-chain-body" style="padding: 40px 20px;">
            <div class="kill-chain-container" style="display: flex; justify-content: space-between; align-items: center; position: relative;">
                <!-- connecting line -->
                <div style="position: absolute; top: 40px; left: 5%; right: 5%; height: 4px; background: rgba(64,197,113,0.1); z-index: 0;"></div>
                
                {% for stage_name, stage_data in kill_chain.items() %}
                <div class="kc-stage {% if stage_data.active %}active{% endif %}" style="position: relative; z-index: 1; display: flex; flex-direction: column; align-items: center; width: 120px; text-align: center;">
                    <div class="kc-node" style="width: 80px; height: 80px; border-radius: 50%; background: {% if stage_data.active %}rgba(255,59,59,0.15){% else %}rgba(64,197,113,0.05){% endif %}; border: 2px solid {% if stage_data.active %}var(--red){% else %}rgba(64,197,113,0.2){% endif %}; display: flex; align-items: center; justify-content: center; font-size: 1.2em; font-weight: bold; color: {% if stage_data.active %}var(--red){% else %}var(--text-muted){% endif %}; box-shadow: {% if stage_data.active %}0 0 20px rgba(255,59,59,0.3){% else %}none{% endif %}; transition: all 0.3s; cursor: pointer;">
                        {% if stage_data.active %}{{ stage_data.count }}{% else %}0{% endif %}
                    </div>
                    <div class="kc-label" style="margin-top: 15px; font-weight: 600; font-size: 0.9em; color: {% if stage_data.active %}var(--text-bright){% else %}var(--text-muted){% endif %};">{{ stage_name }}</div>
                    <div class="kc-desc" style="margin-top: 8px; font-size: 0.75em; color: var(--text-muted); opacity: 0; transition: opacity 0.3s; position: absolute; top: 130px; width: 160px; pointer-events: none; background: var(--dark-surface); padding: 8px; border: 1px solid rgba(64,197,113,0.2); border-radius: 6px; z-index: 10;">{{ stage_data.desc }}</div>
                </div>
                {% endfor %}
            </div>
            <style>
                .kc-stage:hover .kc-desc { opacity: 1 !important; }
                .kc-stage.active .kc-node { animation: pulse-red 2.5s infinite; }
                @keyframes pulse-red {
                    0% { box-shadow: 0 0 0 0 rgba(255,59,59,0.4); }
                    70% { box-shadow: 0 0 0 15px rgba(255,59,59,0); }
                    100% { box-shadow: 0 0 0 0 rgba(255,59,59,0); }
                }
            </style>
        </div>
    </div>
</div>

<!-- 2. MITRE & Diamond Model -->
<div class="charts-row">
    <!-- MITRE Matrix -->
    <div class="chart-card" style="flex: 2;">
        <div class="chart-header">
            <div style="display: flex; justify-content: space-between; width: 100%;">
                <h3>MITRE ATT&CK Navigator</h3>
                <div class="chart-badge">Observed Tactics</div>
            </div>
        </div>
        <div class="chart-body" style="padding: 20px; overflow-x: auto;">
            <div class="mitre-matrix" style="display: grid; grid-template-columns: repeat(12, minmax(120px, 1fr)); gap: 8px;">
                {% for col in mitre_matrix %}
                <div class="mitre-col">
                    <div class="mitre-tactic" style="background: rgba(64,197,113,0.1); border: 1px solid var(--green); color: var(--green-bright); padding: 8px; text-align: center; font-size: 0.75em; font-weight: bold; border-radius: 4px; margin-bottom: 8px;">
                        {{ col.tactic }}
                    </div>
                    {% for tech in col.techniques %}
                    <div class="mitre-tech" style="background: rgba(255,59,59, {% if tech.count > 100 %}0.6{% elif tech.count > 10 %}0.4{% else %}0.2{% endif %}); border: 1px solid var(--red); color: #fff; padding: 6px; text-align: center; font-size: 0.7em; border-radius: 4px; margin-bottom: 4px; cursor: pointer; transition: transform 0.2s;" title="{{ tech.count }} events">
                        {{ tech.name }}
                    </div>
                    {% endfor %}
                </div>
                {% endfor %}
            </div>
        </div>
    </div>

    <!-- Diamond Model -->
    <div class="chart-card" style="flex: 1;">
        <div class="chart-header">
            <h3>Diamond Model</h3>
            <div class="chart-badge severity">Campaign Analysis</div>
        </div>
        <div class="chart-body" style="padding: 30px 20px; display: flex; align-items: center; justify-content: center; min-height: 400px;">
            <div class="diamond-container" style="position: relative; width: 280px; height: 280px; margin-top: -20px;">
                <!-- Edges -->
                <svg width="280" height="280" style="position: absolute; top: 0; left: 0; z-index: 0;">
                    <line x1="140" y1="20" x2="20" y2="140" stroke="rgba(64,197,113,0.3)" stroke-width="2" />
                    <line x1="140" y1="20" x2="260" y2="140" stroke="rgba(64,197,113,0.3)" stroke-width="2" />
                    <line x1="20" y1="140" x2="140" y2="260" stroke="rgba(64,197,113,0.3)" stroke-width="2" />
                    <line x1="260" y1="140" x2="140" y2="260" stroke="rgba(64,197,113,0.3)" stroke-width="2" />
                    <line x1="20" y1="140" x2="260" y2="140" stroke="rgba(64,197,113,0.1)" stroke-width="1" stroke-dasharray="5,5" />
                    <line x1="140" y1="20" x2="140" y2="260" stroke="rgba(64,197,113,0.1)" stroke-width="1" stroke-dasharray="5,5" />
                </svg>
                
                <!-- Nodes -->
                <!-- Adversary (Top) -->
                <div class="diamond-node" style="position: absolute; top: -10px; left: 50%; transform: translateX(-50%); text-align: center; z-index: 1;">
                    <div class="d-icon" style="background: var(--dark-surface); border: 2px solid var(--red); width: 60px; height: 60px; border-radius: 8px; transform: rotate(45deg); margin: 0 auto; display: flex; align-items: center; justify-content: center; box-shadow: 0 0 15px rgba(255,59,59,0.2);">
                        <svg style="transform: rotate(-45deg); color: var(--red);" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2a10 10 0 1 0 10 10H12V2z"/></svg>
                    </div>
                    <div style="margin-top: 15px; font-weight: bold; font-size: 0.85em; color: var(--text-bright);">Adversary</div>
                    <div style="font-size: 0.7em; color: var(--red); max-width: 140px; margin: 0 auto;">{{ diamond_model.adversary }}</div>
                </div>
                
                <!-- Infrastructure (Left) -->
                <div class="diamond-node" style="position: absolute; top: 50%; left: -30px; transform: translateY(-50%); text-align: center; z-index: 1;">
                    <div class="d-icon" style="background: var(--dark-surface); border: 2px solid var(--orange); width: 60px; height: 60px; border-radius: 8px; transform: rotate(45deg); margin: 0 auto; display: flex; align-items: center; justify-content: center; box-shadow: 0 0 15px rgba(255,146,43,0.2);">
                        <svg style="transform: rotate(-45deg); color: var(--orange);" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>
                    </div>
                    <div style="margin-top: 15px; font-weight: bold; font-size: 0.85em; color: var(--text-bright);">Infrastructure</div>
                    <div style="font-size: 0.7em; color: var(--orange); max-width: 100px; margin: 0 auto; word-break: break-all;">{{ diamond_model.infrastructure }}</div>
                </div>

                <!-- Capability (Right) -->
                <div class="diamond-node" style="position: absolute; top: 50%; right: -30px; transform: translateY(-50%); text-align: center; z-index: 1;">
                    <div class="d-icon" style="background: var(--dark-surface); border: 2px solid var(--orange); width: 60px; height: 60px; border-radius: 8px; transform: rotate(45deg); margin: 0 auto; display: flex; align-items: center; justify-content: center; box-shadow: 0 0 15px rgba(255,146,43,0.2);">
                        <svg style="transform: rotate(-45deg); color: var(--orange);" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>
                    </div>
                    <div style="margin-top: 15px; font-weight: bold; font-size: 0.85em; color: var(--text-bright);">Capability</div>
                    <div style="font-size: 0.7em; color: var(--orange); max-width: 100px; margin: 0 auto;">{{ diamond_model.capability }}</div>
                </div>

                <!-- Victim (Bottom) -->
                <div class="diamond-node" style="position: absolute; bottom: -10px; left: 50%; transform: translateX(-50%); text-align: center; z-index: 1;">
                    <div class="d-icon" style="background: var(--dark-surface); border: 2px solid var(--green); width: 60px; height: 60px; border-radius: 8px; transform: rotate(45deg); margin: 0 auto; display: flex; align-items: center; justify-content: center; box-shadow: 0 0 15px rgba(64,197,113,0.2);">
                        <svg style="transform: rotate(-45deg); color: var(--green);" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                    </div>
                    <div style="margin-top: 15px; font-weight: bold; font-size: 0.85em; color: var(--text-bright);">Victim</div>
                    <div style="font-size: 0.7em; color: var(--green); max-width: 140px; margin: 0 auto;">{{ diamond_model.victim }}</div>
                </div>
            </div>
            <style>
                .mitre-tech:hover { transform: translateY(-2px); box-shadow: 0 4px 12px rgba(255,59,59,0.3); }
                .d-icon:hover { transform: rotate(45deg) scale(1.1) !important; transition: all 0.3s; }
                .d-icon { transition: all 0.3s; cursor: pointer; }
            </style>
        </div>
    </div>
</div>

'''

new_content = content.replace('<!-- Charts Row: Category + Severity -->', injection + '\n<!-- Charts Row: Category + Severity -->')

with open(path, 'w', encoding='utf-8') as f:
    f.write(new_content)

print('Successfully injected frontend HTML structure for CTI frameworks.')
