import re

with open('templates/dashboard.html', 'r', encoding='utf-8') as f:
    content = f.read()

# Replace all premium classes
content = content.replace(' stage-number-premium neon-node', '')
content = content.replace(' premium-glass-card hover-lift anim-stagger-1', '')
content = content.replace(' premium-glass-card hover-lift anim-stagger-2', '')
content = content.replace(' premium-glass-card hover-lift anim-stagger-3', '')
content = content.replace(' premium-glass-card hover-lift anim-stagger-4', '')
content = content.replace(' metallic-text', '')
content = content.replace('class="architecture-card animated-border"', 'class="architecture-card"')
content = content.replace('class="chart-container-premium"', 'style="position: relative;"')

content = re.sub(r' class="chart-card glass-panel[^"]*"', ' class="chart-card"', content)
content = re.sub(r' class="stat-card premium-glass-card[^"]*"', ' class="stat-card"', content)

with open('templates/dashboard.html', 'w', encoding='utf-8') as f:
    f.write(content)

print('Cleaned dashboard.html')
