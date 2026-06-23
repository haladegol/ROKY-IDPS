with open('templates/settings.html', 'r', encoding='utf-8') as f:
    content = f.read()

email_channel_block = '''                <div style="display: flex; flex-direction: column; gap: 16px;">
                    <!-- Email Channel -->'''

roky_alerts_html = '''                    <!-- ROKY In-App Alerts -->
                    <label class="toggle-label" style="display: flex; align-items: flex-start; gap: 16px; cursor: pointer; padding: 16px; border-radius: 12px; transition: all 0.3s ease; border: 1px solid rgba(64,197,113,0.3); background: rgba(64,197,113,0.05);" onmouseover="this.style.background='rgba(64,197,113,0.08)'" onmouseout="this.style.background='rgba(64,197,113,0.05)'">
                        <div style="display: flex; flex-direction: column; flex: 1;">
                            <span style="font-weight: 700; color: var(--green-light); font-size: 1.05rem; display: flex; align-items: center; gap: 8px;">
                                <img src="{{ url_for('static', filename='img/roky_avatar.png') }}" style="width:18px; border-radius:50%;">
                                ROKY In-App Chatbot Alerts
                            </span>
                            <span style="font-size: 0.85rem; color: var(--text-muted); margin-top: 4px; margin-bottom: 10px;">Select which events will cause ROKY to actively alert you within the UI via speech bubbles.</span>
                            
                            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-left: 26px;">
                                <label style="display:flex;align-items:center;gap:10px;cursor:pointer;">
                                    <input type="checkbox" name="roky_auth_enabled" {% if config.roky_auth_enabled %}checked{% endif %}>
                                    <span>Auth / Brute Force Alerts</span>
                                </label>
                                <label style="display:flex;align-items:center;gap:10px;cursor:pointer;">
                                    <input type="checkbox" name="roky_login_enabled" {% if config.roky_login_enabled %}checked{% endif %}>
                                    <span>Successful Login to Dashboard</span>
                                </label>
                                <label style="display:flex;align-items:center;gap:10px;cursor:pointer;">
                                    <input type="checkbox" name="roky_db_login_enabled" {% if config.roky_db_login_enabled %}checked{% endif %}>
                                    <span>Successful Login to Database</span>
                                </label>
                                <label style="display:flex;align-items:center;gap:10px;cursor:pointer;">
                                    <input type="checkbox" name="roky_root_login_enabled" {% if config.roky_root_login_enabled %}checked{% endif %}>
                                    <span>Login as Root (Elevation)</span>
                                </label>
                            </div>
                        </div>
                    </label>
'''

if email_channel_block in content:
    content = content.replace(email_channel_block, roky_alerts_html + '\n' + email_channel_block)
    with open('templates/settings.html', 'w', encoding='utf-8') as f:
        f.write(content)
    print('Updated settings.html')
else:
    print('Could not find email_channel_block')
