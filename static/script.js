let isLockedDown = false;
let activeModule = null;

async function fetchStatus() {
    try {
        const response = await fetch('/api/status');
        const data = await response.json();

        const consoleDiv = document.getElementById('console-output');
        consoleDiv.textContent = data.logs.join('\n');
        consoleDiv.scrollTop = consoleDiv.scrollHeight;

        document.getElementById('telemetry-ops').textContent = `Total Ops: ${data.ops}`;
        document.getElementById('telemetry-entities').textContent = `Entities: ${data.entities}`;

        const riskDiv = document.getElementById('telemetry-risk');
        riskDiv.textContent = `Risk Level: ${data.risk_level}`;
        if (data.risk_level < 40) riskDiv.style.color = "var(--accent-green)";
        else if (data.risk_level < 75) riskDiv.style.color = "var(--accent-orange)";
        else riskDiv.style.color = "var(--accent-red)";

        isLockedDown = data.lockdown;
        const lockdownBtn = document.getElementById('btn-lockdown');
        const statusDiv = document.getElementById('sys-status');
        const moduleBtns = document.querySelectorAll('.module-btn');

        if (isLockedDown) {
            lockdownBtn.textContent = "[ DISENGAGE LOCKDOWN ]";
            lockdownBtn.classList.add('active');
            statusDiv.textContent = "[ LOCKDOWN ACTIVE ]";
            statusDiv.style.color = "var(--accent-red)";
            moduleBtns.forEach(btn => btn.disabled = true);
        } else {
            lockdownBtn.textContent = "[ EMERGENCY LOCKDOWN ]";
            lockdownBtn.classList.remove('active');

            if (data.active_module) {
                statusDiv.textContent = `[ SCANNING: ${data.active_module.toUpperCase()} ]`;
                statusDiv.style.color = "var(--accent-orange)";
                moduleBtns.forEach(btn => btn.disabled = true);
            } else {
                statusDiv.textContent = "[ SYSTEM IDLE ]";
                statusDiv.style.color = "var(--accent-green)";
                moduleBtns.forEach(btn => btn.disabled = false);
            }
        }

        updateVisualPanel(data.latest_result);
    } catch (e) {
        console.error("Status check failed", e);
    }
}

async function runModule(moduleName) {
    if (moduleName === 'Reports') {
        window.location.href = '/reports';
        return;
    }

    const target = document.getElementById('target').value || '127.0.0.1';

    try {
        const response = await fetch('/api/run', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ module: moduleName, target: target })
        });

        const result = await response.json();
        if (result.error) alert(result.error);

        fetchStatus();
    } catch (e) {
        alert("Failed to start module");
    }
}

async function toggleLockdown() {
    try {
        await fetch('/api/lockdown', { method: 'POST' });
        fetchStatus();
    } catch (e) {
        alert("Failed to toggle lockdown");
    }
}

let _cpuChart = null;
let _tempChart = null;
let _readinessChart = null;
let _severityChart = null;
let _lastVisualModule = "";

const CHART_DEFAULTS = {
    plugins: { legend: { display: false } },
    animation: false,
    scales: {
        y: {
            ticks: { color: '#C9D1D9', font: { family: 'Courier New' } },
            grid: { color: '#30363D' }
        },
        x: {
            ticks: { color: '#C9D1D9', font: { family: 'Courier New' } },
            grid: { display: false }
        }
    }
};

function renderHwmonCharts(data) {
    const cpu = data.cpu || {};
    const thermal = data.thermal || {};
    const risk = data.risk_assessment || {};
    const score = risk.overall !== undefined ? risk.overall : 0;

    document.getElementById('visual-panel').style.display = 'block';
    document.getElementById('hwmon-visual').style.display = 'block';
    document.getElementById('cve-visual').style.display = 'none';

    if (_cpuChart) _cpuChart.destroy();
    _cpuChart = new Chart(document.getElementById('chart-cpu'), {
        type: 'bar',
        data: {
            labels: ['Average', 'Maximum', 'Minimum'],
            datasets: [{
                data: [cpu.avg_usage_percent || 0, cpu.max_usage_percent || 0, cpu.min_usage_percent || 0],
                backgroundColor: ['#00FFFF', '#FF4444', '#4ADE80'],
                borderColor: 'transparent',
            }]
        },
        options: {
            ...CHART_DEFAULTS,
            scales: {
                ...CHART_DEFAULTS.scales,
                y: {
                    ...CHART_DEFAULTS.scales.y,
                    min: 0,
                    max: 100
                }
            }
        }
    });

    if (_tempChart) _tempChart.destroy();
    _tempChart = new Chart(document.getElementById('chart-temp'), {
        type: 'bar',
        data: {
            labels: ['Average', 'Maximum', 'Current'],
            datasets: [{
                data: [thermal.avg_temp_c || 0, thermal.max_temp_c || 0, thermal.current_temp_c || 0],
                backgroundColor: ['#4ADE80', '#FF4444', '#00FFFF'],
                borderColor: 'transparent',
            }]
        },
        options: CHART_DEFAULTS
    });

    const scoreColor = score >= 70 ? '#4ADE80' : score >= 40 ? '#F59E0B' : '#FF4444';

    if (_readinessChart) _readinessChart.destroy();
    _readinessChart = new Chart(document.getElementById('chart-readiness'), {
        type: 'doughnut',
        data: {
            datasets: [{
                data: [score, 100 - score],
                backgroundColor: [scoreColor, '#1a1a2e'],
                borderColor: 'transparent',
            }]
        },
        options: {
            animation: false,
            cutout: '68%',
            plugins: { legend: { display: false } }
        }
    });

    const scoreEl = document.getElementById('readiness-score');
    scoreEl.textContent = `${score}/100`;
    scoreEl.style.color = scoreColor;

    const battData = data.battery || {};
    const charge = battData.current_charge !== undefined ? battData.current_charge : '--';
    const battStatus = battData.status || '--';
    const plugged = battData.plugged_in ? ' · Charging' : '';
    const chargeColor = (typeof charge === 'number')
        ? (charge >= 50 ? '#4ADE80' : charge >= 20 ? '#F59E0B' : '#FF4444')
        : '#97a8be';

    const chargeEl = document.getElementById('hwmon-battery-charge');
    chargeEl.textContent = typeof charge === 'number' ? `${charge}%` : charge;
    chargeEl.style.color = chargeColor;

    document.getElementById('hwmon-battery-status').textContent = `${battStatus}${plugged}`;

    const powerData = data.power || {};
    const avgW = powerData.avg_power_w !== undefined ? powerData.avg_power_w.toFixed(2) : '--';
    const maxW = powerData.max_power_w !== undefined ? powerData.max_power_w.toFixed(2) : '--';

    document.getElementById('hwmon-power-avg').textContent = avgW !== '--' ? `${avgW}W` : '--';
    document.getElementById('hwmon-power-max').textContent = maxW !== '--' ? `Max: ${maxW}W` : '';

    const riskColor = v => ({
        CRITICAL: '#FF4444',
        WARNING: '#F59E0B',
        OK: '#4ADE80'
    })[(v || '').toUpperCase()] || '#97a8be';

    ['thermal', 'battery', 'power'].forEach(key => {
        const el = document.getElementById(`hwmon-risk-${key}`);
        const val = risk[key] || 'N/A';
        el.textContent = val;
        el.style.color = riskColor(val);
    });
}

function renderCveCharts(data) {
    const summary = data.severity_summary || {};
    const vulns = data.vulnerabilities || [];

    document.getElementById('visual-panel').style.display = 'block';
    document.getElementById('cve-visual').style.display = 'block';
    document.getElementById('hwmon-visual').style.display = 'none';

    if (_severityChart) _severityChart.destroy();
    _severityChart = new Chart(document.getElementById('chart-severity'), {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low', 'Unknown'],
            datasets: [{
                data: [
                    summary.CRITICAL || 0,
                    summary.HIGH || 0,
                    summary.MEDIUM || 0,
                    summary.LOW || 0,
                    summary.UNKNOWN || 0
                ],
                backgroundColor: ['#FF4444', '#F59E0B', '#FACC15', '#4ADE80', '#555555'],
                borderColor: 'transparent',
            }]
        },
        options: {
            animation: false,
            plugins: {
                legend: {
                    labels: {
                        color: '#C9D1D9',
                        font: { family: 'Courier New', size: 11 }
                    }
                }
            }
        }
    });

    const tbody = document.getElementById('cve-table-body');
    const noResults = document.getElementById('cve-no-results');
    tbody.innerHTML = '';

    const SCOLOR = {
        CRITICAL: '#FF4444',
        HIGH: '#F59E0B',
        MEDIUM: '#FACC15',
        LOW: '#4ADE80',
        UNKNOWN: '#888888'
    };

    if (vulns.length === 0) {
        noResults.textContent = (data.services_scanned || 0) === 0
            ? 'No service data available from LAN scan. Re-run LAN Scanning first.'
            : 'No CVEs found for scanned services. Network looks clean.';
        noResults.style.display = 'block';
    } else {
        noResults.style.display = 'none';
        vulns.forEach(v => {
            const c = SCOLOR[v.severity] || '#888888';
            const row = document.createElement('tr');
            row.innerHTML =
                `<td style="color:${c};white-space:nowrap;">${v.cve_id}</td>` +
                `<td style="white-space:nowrap;">${v.ip}:${v.port}</td>` +
                `<td style="white-space:nowrap;">${v.product} ${v.version || ''}</td>` +
                `<td style="color:${c};font-weight:bold;">${(v.cvss_score || 0).toFixed(1)}</td>` +
                `<td style="color:${c};">${v.severity}</td>` +
                `<td style="color:#C9D1D9;">${v.description}</td>`;
            tbody.appendChild(row);
        });
    }
}

function updateVisualPanel(latestResult) {
    if (!latestResult || !latestResult.module) return;

    const mod = latestResult.module;
    const data = latestResult.data || {};

    if (mod === _lastVisualModule) return;
    _lastVisualModule = mod;

    if (mod === 'Hardware Monitor' && Object.keys(data).length > 0) {
        renderHwmonCharts(data);
    } else if (mod === 'CVE Matcher' && Object.keys(data).length > 0) {
        renderCveCharts(data);
    }
}

setInterval(fetchStatus, 1000);
fetchStatus();