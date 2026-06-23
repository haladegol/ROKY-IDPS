    // --- 1. Traditional Cell-Based Source IP × Hour Heatmap ---
    const HM = {{ pro_heatmap|tojson }};
    const hmCanvas = document.getElementById('proHeatmapCanvas');
    const hmCtx = hmCanvas.getContext('2d');
    const hmTooltip = document.getElementById('hmTooltip');
    const hmWrap = document.getElementById('proHeatmapWrap');

    if (HM.ips.length > 0) {
        const LM = 148, TM = 44, RM = 6, BM = 4;
        const DPR = window.devicePixelRatio || 1;
        const ROWS = HM.ips.length, COLS = 24;

        // Build cell lookup & raw value grid
        const cellMap = {};
        HM.cells.forEach(c => { cellMap[c.r + ',' + c.c] = c; });
        const logMax = Math.log10(HM.max + 1) || 1;

        const rawGrid = [];
        for (let r = 0; r < ROWS; r++) {
            rawGrid[r] = [];
            for (let c = 0; c < COLS; c++) {
                const cell = cellMap[r + ',' + c];
                rawGrid[r][c] = cell ? cell.v : 0;
            }
        }

        // Color: Yellow -> Orange -> Red -> Dark Red
        function hmColor(v) {
            if (v <= 0) return 'rgba(15, 28, 25, 0.6)'; // dark base
            const t = Math.min(1, Math.log10(v + 1) / logMax);
            if (t < 0.3) {
                const u = t / 0.3;
                return `rgb(255, ${Math.round(255 - 100*u)}, 0)`;
            } else if (t < 0.7) {
                const u = (t - 0.3) / 0.4;
                return `rgb(255, ${Math.round(155 - 155*u)}, 0)`;
            } else {
                const u = (t - 0.7) / 0.3;
                return `rgb(${Math.round(255 - 150*u)}, 0, 0)`;
            }
        }

        function hmResize() {
            const W = hmWrap.clientWidth;
            const cellW = (W - LM - RM) / COLS;
            const cellH = Math.max(30, Math.min(45, cellW * 0.8));
            const gridH = ROWS * cellH;
            const H = TM + gridH + BM;
            hmCanvas.width = W * DPR; hmCanvas.height = H * DPR;
            hmCanvas.style.width = W + 'px'; hmCanvas.style.height = H + 'px';
            hmCtx.setTransform(DPR, 0, 0, DPR, 0, 0);
            return { W, H, cellW, cellH, gridH };
        }

        let hovered = null;
        let dims = hmResize();

        function hmDraw() {
            const {W, H, cellW, cellH, gridH} = dims;
            hmCtx.clearRect(0, 0, W, H);

            // ── Draw Cells ──
            for (let ri = 0; ri < ROWS; ri++) {
                for (let ci = 0; ci < COLS; ci++) {
                    const cx = LM + ci * cellW, cy = TM + ri * cellH;
                    const v = rawGrid[ri][ci];
                    hmCtx.fillStyle = hmColor(v);
                    
                    // Draw cell with 1px padding for grid look
                    hmCtx.fillRect(cx + 1, cy + 1, cellW - 2, cellH - 2);

                    // Draw text inside cell
                    if (v > 0) {
                        const t = Math.log10(v + 1) / logMax;
                        hmCtx.fillStyle = (t > 0.5) ? '#ffffff' : '#000000';
                        // Adjust font size based on cell width
                        const fontSize = Math.max(8, Math.min(12, cellW * 0.4));
                        hmCtx.font = `600 ${fontSize}px "Inter", sans-serif`;
                        hmCtx.textAlign = 'center';
                        hmCtx.textBaseline = 'middle';
                        hmCtx.fillText(v, cx + cellW/2, cy + cellH/2);
                    }
                }
            }

            // ── Hover cell highlight ──
            if (hovered) {
                const hx = LM + hovered.c * cellW, hy = TM + hovered.r * cellH;
                hmCtx.strokeStyle = '#ffffff';
                hmCtx.lineWidth = 2;
                hmCtx.strokeRect(hx + 1, hy + 1, cellW - 2, cellH - 2);
            }

            // ── Hour labels (above grid) ──
            hmCtx.textAlign = 'center';
            hmCtx.textBaseline = 'bottom';
            const hrLabels = ['12AM','','','3AM','','','6AM','','','9AM','','','12PM','','','3PM','','','6PM','','','9PM','',''];
            for (let h = 0; h < 24; h++) {
                const cx = LM + h * cellW + cellW / 2;
                if (hrLabels[h]) {
                    hmCtx.font = '600 10.5px "Inter", sans-serif';
                    hmCtx.fillStyle = '#8fb8a8';
                    hmCtx.fillText(hrLabels[h], cx, TM - 14);
                    // Tick mark
                    hmCtx.strokeStyle = 'rgba(143,184,168,0.4)';
                    hmCtx.lineWidth = 1;
                    hmCtx.beginPath(); hmCtx.moveTo(cx, TM - 6); hmCtx.lineTo(cx, TM); hmCtx.stroke();
                } else {
                    hmCtx.strokeStyle = 'rgba(143,184,168,0.15)';
                    hmCtx.lineWidth = 0.5;
                    hmCtx.beginPath(); hmCtx.moveTo(cx, TM - 3); hmCtx.lineTo(cx, TM); hmCtx.stroke();
                }
            }

            // ── IP labels (left of grid) ──
            hmCtx.textAlign = 'right';
            hmCtx.textBaseline = 'middle';
            HM.ips.forEach((ipInfo, ri) => {
                const rowY = TM + ri * cellH;
                const isHovRow = hovered && hovered.r === ri;
                
                hmCtx.font = '600 11.5px "JetBrains Mono", monospace';
                hmCtx.fillStyle = isHovRow ? '#B0E4CC' : '#7a9a8e';
                const ipLabel = ipInfo.ip.length > 18 ? ipInfo.ip.slice(0,17) + '…' : ipInfo.ip;
                hmCtx.fillText(ipLabel, LM - 12, rowY + cellH / 2 - 4);
                
                hmCtx.font = '600 9px "Inter", sans-serif';
                hmCtx.fillStyle = isHovRow ? '#5a8a78' : '#2d5548';
                hmCtx.fillText(ipInfo.total + ' events', LM - 12, rowY + cellH / 2 + 10);
            });
        }

        // ── Mouse tracking ──
        hmCanvas.addEventListener('mousemove', (e) => {
            const rect = hmCanvas.getBoundingClientRect();
            const mx = e.clientX - rect.left, my = e.clientY - rect.top;
            const {cellW, cellH} = dims;
            const ci = Math.floor((mx - LM) / cellW);
            const ri = Math.floor((my - TM) / cellH);

            if (ci >= 0 && ci < 24 && ri >= 0 && ri < HM.ips.length && mx >= LM) {
                hovered = {r: ri, c: ci};
                hmDraw();
                const cell = cellMap[ri + ',' + ci];
                const v = cell ? cell.v : 0;
                const ipInfo = HM.ips[ri];
                let html = `<div class="tt-ip">${ipInfo.ip}</div>`;
                html += `<div style="margin:4px 0"><span class="tt-hour">${ci.toString().padStart(2,'0')}:00–${ci.toString().padStart(2,'0')}:59</span></div>`;
                html += `<div class="tt-count">${v} <span style="font-size:0.7rem;font-weight:400;color:#7a9a8e">events</span></div>`;
                if (cell && v > 0) {
                    html += '<div class="tt-sev-row">';
                    if (cell.cr) html += `<span class="tt-sev cr">CRIT ${cell.cr}</span>`;
                    if (cell.hi) html += `<span class="tt-sev hi">HIGH ${cell.hi}</span>`;
                    if (cell.md) html += `<span class="tt-sev md">MED ${cell.md}</span>`;
                    if (cell.lo) html += `<span class="tt-sev lo">LOW ${cell.lo}</span>`;
                    html += '</div>';
                    if (cell.cats && cell.cats.length) html += `<div class="tt-cats">${cell.cats.join(' · ')}</div>`;
                }
                hmTooltip.innerHTML = html;
                hmTooltip.classList.add('visible');
                let tx = e.clientX + 16, ty = e.clientY - 10;
                if (tx + 240 > window.innerWidth) tx = e.clientX - 250;
                if (ty + 160 > window.innerHeight) ty = e.clientY - 160;
                hmTooltip.style.left = tx + 'px'; hmTooltip.style.top = ty + 'px';
            } else {
                if (hovered) { hovered = null; hmDraw(); }
                hmTooltip.classList.remove('visible');
            }
        });
        hmCanvas.addEventListener('mouseleave', () => {
            hovered = null; hmDraw(); hmTooltip.classList.remove('visible');
        });

        // Legend gradient bar
        const legCanvas = document.getElementById('hmLegendBar');
        const legCtx = legCanvas.getContext('2d');
        const grad = legCtx.createLinearGradient(0, 0, 180, 0);
        for (let i = 0; i <= 20; i++) {
            const t = i / 20;
            grad.addColorStop(t, hmColor(Math.pow(10, t * logMax) - 1));
        }
        legCtx.fillStyle = grad;
        legCtx.beginPath(); legCtx.roundRect(0, 0, 180, 10, 5); legCtx.fill();

        hmDraw();
        window.addEventListener('resize', () => { dims = hmResize(); hmDraw(); });
    } else {
        document.getElementById('proHeatmapWrap').innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:180px;color:#5a8a78;font-style:italic;">No source IP data yet — upload and analyze traffic files to populate this heatmap.</div>';
    }
