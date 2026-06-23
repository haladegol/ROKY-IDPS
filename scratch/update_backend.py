import re
def update_file(filepath):
    with open(filepath, 'r', encoding='utf-8') as f:
        code = f.read()
    def replacer(match):
        return "config.notification_settings.get('" + match.group(1) + "', True)"
    code = re.sub(r"getattr\(config,\s*'((?:alert|roky)_[a-zA-Z0-9_]+_enabled)',\s*True\)", replacer, code)
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(code)

update_file('routes/auth.py')
update_file('routes/response.py')
update_file('utils/ips_engine.py')
print('Done!')
