// Wait for DOM to be ready
document.addEventListener('DOMContentLoaded', function () {
    // Get app configuration from data attributes
    const appData = document.getElementById('app-data');
    if (appData) {
        window.APP_CONFIG = {
            loginUrl: appData.dataset.loginUrl,
            analyticsUrl: appData.dataset.analyticsUrl,
            isAuthenticated: appData.dataset.authenticated === 'true'
        };
    }

    // Local Time Conversion Helper
    const localizeTimestamps = () => {
        const timeElements = document.querySelectorAll('.local-time');
        const formatOptions = {
            year: 'numeric', month: 'short', day: 'numeric',
            hour: '2-digit', minute: '2-digit', second: '2-digit',
            hour12: true
        };
        const formatter = new Intl.DateTimeFormat(undefined, formatOptions);

        timeElements.forEach(el => {
            const rawTime = el.textContent.trim();
            if (!rawTime || rawTime === 'N/A') return;

            try {
                // Flask usually gives ISO format
                let date;
                if (rawTime.includes(' ')) {
                    // Handle "YYYY-MM-DD HH:MM:SS" format often used in SQLite
                    date = new Date(rawTime.replace(' ', 'T') + 'Z');
                } else {
                    date = new Date(rawTime.endsWith('Z') ? rawTime : rawTime + 'Z');
                }

                if (!isNaN(date.getTime())) {
                    el.textContent = formatter.format(date);
                    el.classList.remove('local-time'); // Prevent double processing
                    el.title = `Original (UTC): ${rawTime}`;
                }
            } catch (e) {
                console.error("Localization error:", e, rawTime);
            }
        });
    };

    // Initial localization
    localizeTimestamps();

    const quickCreateModal = document.getElementById('quickCreateModal');
    if (quickCreateModal) {
        const behaviorRule = quickCreateModal.querySelector('#modalBehaviorRule');
        const progressiveFields = quickCreateModal.querySelector('#modalProgressiveFields');
        const urls = progressiveFields.querySelectorAll('input[type="url"]');

        window.toggleModalFields = function () {
            const isProgression = behaviorRule.value === 'progression';
            progressiveFields.style.display = isProgression ? 'block' : 'none';
            urls.forEach(input => {
                input.required = isProgression;
                input.disabled = !isProgression;
            });
        };

        quickCreateModal.addEventListener('hidden.bs.modal', function () {
            behaviorRule.querySelector('option[selected]').selected = true;
            window.toggleModalFields();
        });
        window.toggleModalFields();
    }

    // Global functions for navigation
    window.showCreateLinkModal = function () {
        if (window.APP_CONFIG && window.APP_CONFIG.isAuthenticated) {
            if (quickCreateModal) bootstrap.Modal.getOrCreateInstance(quickCreateModal).show();
        } else {
            window.location.href = window.APP_CONFIG ? window.APP_CONFIG.loginUrl : '/login';
        }
    };

    window.showAnalyticsOverview = function () {
        if (window.APP_CONFIG && window.APP_CONFIG.isAuthenticated) {
            window.location.href = window.APP_CONFIG.analyticsUrl;
        } else {
            window.location.href = window.APP_CONFIG ? window.APP_CONFIG.loginUrl : '/login';
        }
    };

    // Chart.js default configuration
    Chart.defaults.font.family = "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif";
    Chart.defaults.color = '#6b7280';

    // Dashboard Link Status Chart (for index page)
    if (window.dashboardData && document.getElementById('linkStatusChart')) {
        const linkStats = window.dashboardData.linkStats || [];

        if (linkStats.length > 0) {
            const labels = linkStats.map(item => item.state);
            const data = linkStats.map(item => item.count);
            const colors = {
                'Active': 'rgba(34, 197, 94, 0.8)',
                'High Interest': 'rgba(59, 130, 246, 0.8)',
                'Decaying': 'rgba(251, 191, 36, 0.8)',
                'Inactive': 'rgba(239, 68, 68, 0.8)',
                'Paused': 'rgba(71, 85, 105, 0.8)'
            };

            const backgroundColors = labels.map(label => colors[label] || 'rgba(107, 114, 128, 0.8)');
            const borderColors = labels.map(label => colors[label]?.replace('0.8', '1') || '#6b7280');

            new Chart(document.getElementById('linkStatusChart'), {
                type: 'doughnut',
                data: {
                    labels: labels,
                    datasets: [{
                        data: data,
                        backgroundColor: backgroundColors,
                        borderColor: borderColors,
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: {
                                padding: 15,
                                usePointStyle: true,
                                pointStyle: 'circle',
                                font: {
                                    size: 12
                                }
                            }
                        },
                        tooltip: {
                            backgroundColor: 'rgba(0, 0, 0, 0.8)',
                            padding: 12,
                            cornerRadius: 8,
                            callbacks: {
                                label: function (context) {
                                    const total = context.dataset.data.reduce((a, b) => a + b, 0);
                                    const percentage = ((context.parsed * 100) / total).toFixed(1);
                                    return `${context.label}: ${context.parsed} (${percentage}%)`;
                                }
                            }
                        }
                    }
                }
            });
        }
    }

    const clicksCanvas = document.getElementById('overviewDailyClicksChart');
    if (clicksCanvas && window.dashboardData) {
        const daily = window.dashboardData.dailyClicks;
        new Chart(clicksCanvas, {
            type: 'bar',
            data: {
                labels: daily.map(row => row.date),
                datasets: [{ label: 'Clicks', data: daily.map(row => row.count), backgroundColor: '#2563eb' }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { title: { display: true, text: 'Dates with clicks (UTC)' } },
                    y: { beginAtZero: true, ticks: { precision: 0 } }
                }
            }
        });
    }

    // Check if we're on the analytics page
    if (!window.analyticsData) {
        if (document.getElementById('attentionDecayChart')) {
            console.error('Analytics data missing! window.analyticsData is undefined.');
        }
        return;
    }

    const data = window.analyticsData;
    console.log('Analytics data loaded:', data);

    // Helper function to show insufficient data message
    function showInsufficientDataMessage(canvasElement) {
        const container = canvasElement.parentElement;
        canvasElement.style.display = 'none';

        const messageDiv = document.createElement('div');
        messageDiv.className = 'alert alert-info d-flex align-items-center justify-content-center';
        messageDiv.style.height = '280px';
        messageDiv.innerHTML = `
            <div class="text-center">
                <svg width="48" height="48" fill="currentColor" class="text-info mb-3" viewBox="0 0 16 16">
                    <path d="M8 16A8 8 0 1 0 8 0a8 8 0 0 0 0 16zm.93-9.412-1 4.705c-.07.34.029.533.304.533.194 0 .487-.07.686-.246l-.088.416c-.287.346-.92.598-1.465.598-.703 0-1.002-.422-.808-1.319l.738-3.468c.064-.293.006-.399-.287-.47l-.451-.081.082-.381 2.29-.287zM8 5.5a1 1 0 1 1 0-2 1 1 0 0 1 0 2z"/>
                </svg>
                <p class="mb-0 fw-medium">Not enough data yet</p>
                <p class="small text-muted mb-0">Waiting for more visitors...</p>
            </div>
        `;
        container.appendChild(messageDiv);
    }

    // Relaxed check: Simply checking if we have ANY data
    function hasData(dataArray) {
        return dataArray && Array.isArray(dataArray) && dataArray.length > 0;
    }

    // 1. Attention Decay Chart
    const attentionCtx = document.getElementById('attentionDecayChart');
    if (attentionCtx) {
        const attentionData = data.attention || [];
        const labels = attentionData.length > 0
            ? attentionData.map(d => d.day)
            : ['No data yet'];
        const chartData = attentionData.length > 0
            ? attentionData.map(d => d.count)
            : [0];

        new Chart(attentionCtx, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Clicks per Day',
                    data: chartData,
                    borderColor: '#2563eb',
                    backgroundColor: 'rgba(37, 99, 235, 0.1)',
                    tension: 0.4,
                    fill: true,
                    pointRadius: 4,
                    pointHoverRadius: 6,
                    pointBackgroundColor: '#2563eb'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    },
                    tooltip: {
                        backgroundColor: 'rgba(0, 0, 0, 0.8)',
                        padding: 12,
                        cornerRadius: 8
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: { precision: 0 },
                        grid: { color: 'rgba(0, 0, 0, 0.05)' }
                    },
                    x: { grid: { display: false } }
                }
            }
        });
    }

    // 2. Click Frequency Chart (Hourly)
    const frequencyCtx = document.getElementById('clickFrequencyChart');
    if (frequencyCtx) {
        const hourlyData = Array(24).fill(0);
        const browserOffsetHours = -new Date().getTimezoneOffset() / 60;

        if (data.hourly) {
            data.hourly.forEach(item => {
                // Shift UTC hour to local hour
                let localHour = Math.round(item.hour + browserOffsetHours) % 24;
                if (localHour < 0) localHour += 24;
                hourlyData[localHour] += item.count;
            });
        }

        // Update the card title to indicate localization
        const hourlyTitle = frequencyCtx.closest('.card-body')?.querySelector('h4');
        if (hourlyTitle) {
            hourlyTitle.innerHTML += ' <small class="text-muted fw-normal" style="font-size: 0.75rem;">(Local Time)</small>';
        }

        new Chart(frequencyCtx, {
            type: 'line',
            data: {
                labels: Array.from({ length: 24 }, (_, i) => i + ':00'),
                datasets: [{
                    label: 'Clicks',
                    data: hourlyData,
                    backgroundColor: 'rgba(37, 99, 235, 0.2)',
                    borderColor: '#2563eb',
                    borderWidth: 3,
                    tension: 0.4,
                    fill: true,
                    pointBackgroundColor: '#fff',
                    pointBorderColor: '#2563eb',
                    pointRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: { precision: 0 },
                        grid: { color: 'rgba(0, 0, 0, 0.05)' }
                    },
                    x: { grid: { display: false } }
                }
            }
        });
    }

    // 3. User Intent - Handled via CSS Funnel in HTML now
    // Chart.js initialization removed to prevent errors


    // 4. Traffic Quality Chart
    // 4. Traffic Quality Chart (Gauge Style)
    const qualityCtx = document.getElementById('trafficQualityChart');
    if (qualityCtx && data.quality) {
        const totalQuality = (data.quality.human || 0) + (data.quality.suspicious || 0);
        const labels = ['Human Traffic', 'Suspicious'];
        const chartData = totalQuality === 0
            ? [1, 0]
            : [data.quality.human || 0, data.quality.suspicious || 0];

        new Chart(qualityCtx, {
            type: 'doughnut',
            data: {
                labels: labels,
                datasets: [{
                    data: chartData,
                    backgroundColor: [
                        '#22c55e', // Vibrant Green
                        '#ef4444'  // Red
                    ],
                    borderWidth: 0,
                    borderRadius: 20,
                    cutout: '75%',
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                rotation: -90,
                circumference: 180,
                layout: {
                    padding: { bottom: 20 }
                },
                plugins: {
                    legend: {
                        display: false
                    },
                    tooltip: {
                        callbacks: {
                            label: function (context) {
                                if (totalQuality === 0) return context.label + ': No data yet';
                                const percentage = ((context.parsed * 100) / totalQuality).toFixed(1);
                                return context.label + ': ' + context.parsed + ' (' + percentage + '%)';
                            }
                        }
                    }
                }
            }
        });
    }

    // 5. Daily Engagement Trends Chart
    // 5. Daily Engagement Trends Chart (Bar Chart)
    const dailyCtx = document.getElementById('dailyEngagementChart');
    if (dailyCtx) {
        const dailyData = data.daily || [];
        const labels = dailyData.length > 0
            ? dailyData.map(d => d.day)
            : ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
        const chartData = dailyData.length > 0
            ? dailyData.map(d => d.count)
            : [0, 0, 0, 0, 0, 0, 0];

        new Chart(dailyCtx, {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Daily Clicks',
                    data: chartData,
                    borderColor: '#0ea5e9',
                    backgroundColor: 'rgba(14, 165, 233, 0.7)',
                    borderWidth: 1,
                    borderRadius: 6,
                    borderSkipped: false
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    },
                    tooltip: {
                        backgroundColor: 'rgba(0, 0, 0, 0.8)',
                        padding: 12,
                        cornerRadius: 8,
                        callbacks: {
                            title: function (context) {
                                return context[0].label;
                            },
                            label: function (context) {
                                if (dailyData.length === 0) return 'No data yet';
                                const total = context.dataset.data.reduce((a, b) => a + b, 0);
                                const percentage = total > 0 ? ((context.parsed.y * 100) / total).toFixed(1) : 0;
                                return `${context.parsed.y} clicks (${percentage}%)`;
                            }
                        }
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: { precision: 0 },
                        grid: { color: 'rgba(0, 0, 0, 0.05)' }
                    },
                    x: {
                        grid: { display: false },
                        ticks: {
                            font: { weight: 'bold' }
                        }
                    }
                }
            }
        });
    }

    // 6. Users by Region (World Map SVG)
    const worldMap = document.getElementById('worldMap');
    if (worldMap) {
        const regionData = data.region || [];
        console.log('Updating World Map with data:', regionData);

        // Map backend continent names to SVG IDs
        const continentMap = {
            'North America': 'na',
            'South America': 'sa',
            'Europe': 'eu',
            'Africa': 'af',
            'Asia': 'as',
            'Oceania': 'oc',
            'Australia': 'oc' // Handle alias
        };

        // Reset all labels to 0
        Object.values(continentMap).forEach(code => {
            const label = document.getElementById(`label-${code}`);
            if (label) label.textContent = '0';
        });

        // Update counts based on data
        regionData.forEach(item => {
            const code = continentMap[item.location];
            if (code) {
                const label = document.getElementById(`label-${code}`);
                const path = document.getElementById(`path-${code}`);

                if (label) {
                    label.textContent = item.count;
                    label.classList.add('label-visible');
                }
                if (path) {
                    // Make active continents simplified blue
                    path.classList.add('continent-active');

                    // Add simple tooltip on hover
                    path.addEventListener('mouseenter', () => {
                        label.style.opacity = '1';
                    });
                    path.addEventListener('mouseleave', () => {
                        // Keep opacity if it has significant data, simplified logic
                    });
                }
            }
        });
    }

    // 7. Device Breakdown (Icons Bar)
    // Logic to update the progress bar widths and labels
    const deviceBarContainer = document.getElementById('deviceBarContainer');
    if (deviceBarContainer && data.device) {
        const deviceData = data.device || [];
        let mobileCount = 0;
        let desktopCount = 0;

        deviceData.forEach(d => {
            const name = d.device.toLowerCase();
            if (name.includes('mobile') || name.includes('android') || name.includes('iphone') || name.includes('ipad') || name.includes('tablet')) {
                mobileCount += d.count;
            } else {
                desktopCount += d.count;
            }
        });

        const totalDevices = mobileCount + desktopCount;
        const mobilePct = totalDevices > 0 ? Math.round((mobileCount / totalDevices) * 100) : 0;
        const desktopPct = totalDevices > 0 ? Math.round((desktopCount / totalDevices) * 100) : 0;

        // Update Widths
        const mobileBar = document.getElementById('deviceBarMobile');
        const desktopBar = document.getElementById('deviceBarDesktop');
        if (mobileBar) mobileBar.style.width = `${mobilePct}%`;
        if (desktopBar) desktopBar.style.width = `${desktopPct}%`;

        // Update Labels with LARGE icons
        const mobileLabel = document.getElementById('deviceLabelMobile');
        const desktopLabel = document.getElementById('deviceLabelDesktop');
        // Mobile Icon
        if (mobileLabel) {
            mobileLabel.innerHTML = `
                <i class="bi bi-phone-vibrate fs-3 d-block mb-1 text-primary"></i>
                <span class="fs-5 fw-bold text-dark">${mobilePct}%</span>
             `;
        }
        // Desktop Icon
        if (desktopLabel) {
            desktopLabel.innerHTML = `
                <i class="bi bi-laptop fs-3 d-block mb-1 text-warning"></i>
                <span class="fs-5 fw-bold text-dark">${desktopPct}%</span>
             `;
        }

        // Update Counts
        const mobileCountEl = document.getElementById('deviceCountMobile');
        const desktopCountEl = document.getElementById('deviceCountDesktop');
        if (mobileCountEl) mobileCountEl.textContent = `${mobileCount} Devices`;
        if (desktopCountEl) desktopCountEl.textContent = `${desktopCount} Devices`;
    }

    // 8. Users by ISP Chart (Pie Chart)
    const ispCtx = document.getElementById('ispChart');
    if (ispCtx) {
        try {
            const ispData = data.isp || [];
            console.log('Rendering ISP Chart with data:', ispData);

            const labels = ispData.length > 0
                ? ispData.map(i => i.provider || 'Other/Unknown')
                : ['No data yet'];
            const chartData = ispData.length > 0
                ? ispData.map(i => i.count)
                : [1];

            new Chart(ispCtx, {
                type: 'pie',
                data: {
                    labels: labels,
                    datasets: [{
                        data: chartData,
                        backgroundColor: [
                            'rgba(37, 99, 235, 0.8)',   // Primary blue
                            'rgba(14, 165, 233, 0.8)',  // Sky blue
                            'rgba(6, 182, 212, 0.8)',   // Cyan
                            'rgba(59, 130, 246, 0.8)',  // Blue
                            'rgba(99, 102, 241, 0.8)',  // Indigo
                            'rgba(16, 185, 129, 0.8)',  // Emerald (accent)
                            'rgba(245, 158, 11, 0.8)',  // Amber (accent)
                            'rgba(139, 92, 246, 0.8)',  // Violet
                            'rgba(168, 85, 247, 0.8)',  // Purple
                            'rgba(148, 163, 184, 0.8)'  // Slate
                        ],
                        borderColor: '#ffffff',
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: {
                                padding: 15,
                                usePointStyle: true,
                                pointStyle: 'circle'
                            }
                        },
                        tooltip: {
                            callbacks: {
                                label: function (context) {
                                    if (ispData.length === 0) return 'No ISP data yet';
                                    const total = context.dataset.data.reduce((a, b) => a + b, 0);
                                    const percentage = ((context.parsed * 100) / total).toFixed(1);
                                    return context.label + ': ' + context.parsed + ' (' + percentage + '%)';
                                }
                            }
                        }
                    }
                }
            });
        } catch (e) {
            console.error('Failed to initialize ISP Chart:', e);
        }
    }

    // 9. Users by Country Chart (Doughnut Chart)
    const countryCtx = document.getElementById('countryChart');
    const countryTableBody = document.getElementById('countryTableBody');

    if (countryCtx) {
        try {
            const countryData = data.country || [];
            const totalVisitors = data.totals?.unique_visitors || 0;
            const visitorShare = count => totalVisitors > 0 ? count * 100 / totalVisitors : 0;

            const labels = countryData.length > 0
                ? countryData.map(c => c.country || 'Unknown')
                : ['No data yet'];
            const chartData = countryData.length > 0
                ? countryData.map(c => c.count)
                : [1];

            // Render Chart
            new Chart(countryCtx, {
                type: 'doughnut',
                data: {
                    labels: labels,
                    datasets: [{
                        data: chartData,
                        backgroundColor: [
                            'rgba(37, 99, 235, 0.8)',   // Primary blue
                            'rgba(14, 165, 233, 0.8)',  // Sky blue
                            'rgba(6, 182, 212, 0.8)',   // Cyan
                            'rgba(16, 185, 129, 0.8)',  // Emerald
                            'rgba(245, 158, 11, 0.8)',  // Amber
                            'rgba(99, 102, 241, 0.8)',  // Indigo
                            'rgba(148, 163, 184, 0.8)'  // Slate
                        ],
                        borderColor: '#ffffff',
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: {
                                padding: 10,
                                usePointStyle: true,
                                pointStyle: 'circle',
                                font: { size: 11 }
                            }
                        },
                        tooltip: {
                            callbacks: {
                                label: function (context) {
                                    if (countryData.length === 0) return 'No country data yet';
                                    const percentage = visitorShare(context.parsed).toFixed(1);
                                    return context.label + ': ' + context.parsed + ' (' + percentage + '%)';
                                }
                            }
                        }
                    },
                    layout: {
                        padding: { bottom: 10 }
                    }
                }
            });

            // Iterate and Populate Table
            if (countryTableBody) {
                if (countryData.length > 0) {
                    const rows = countryData.slice(0, 10).map(item => {
                        const tr = document.createElement('tr');
                        const pct_calc = Math.round(visitorShare(item.count));

                        const countryTd = document.createElement('td');
                        countryTd.className = 'ps-2';
                        countryTd.textContent = item.country || 'Unknown';

                        const statsTd = document.createElement('td');
                        statsTd.className = 'text-end pe-2';

                        const countSpan = document.createElement('span');
                        countSpan.className = 'fw-bold';
                        countSpan.textContent = String(item.count);

                        const pctSpan = document.createElement('span');
                        pctSpan.className = 'text-muted small ms-1';
                        pctSpan.textContent = `(${pct_calc}%)`;

                        statsTd.appendChild(countSpan);
                        statsTd.appendChild(pctSpan);
                        tr.appendChild(countryTd);
                        tr.appendChild(statsTd);
                        return tr;
                    });
                    countryTableBody.replaceChildren(...rows);
                } else {
                    const tr = document.createElement('tr');
                    const td = document.createElement('td');
                    td.colSpan = 2;
                    td.className = 'text-center small text-muted py-3';
                    td.textContent = 'No data available';
                    tr.appendChild(td);
                    countryTableBody.replaceChildren(tr);
                }
            }

        } catch (e) {
            console.error('Failed to initialize Country Chart:', e);
        }
    }

    function sanitizeCsvCell(value) {
        if (typeof value !== 'string' || value.length === 0) {
            return value;
        }
        if (value[0] === '\t' || value[0] === '\r' || value[0] === '\n') {
            return "'" + value;
        }
        const trimmed = value.trimStart();
        if (!trimmed) {
            return value;
        }
        if (['=', '+', '-', '@'].includes(trimmed[0])) {
            return "'" + value;
        }
        return value;
    }

    function escapeCsvField(value) {
        const safe = sanitizeCsvCell(value === null || value === undefined ? '' : value);
        const text = String(safe);
        if (/[",\r\n]/.test(text)) {
            return `"${text.replace(/"/g, '""')}"`;
        }
        return text;
    }

    // Export to CSV Function
    window.exportToCSV = function () {
        if (!data) return;

        const intent = data.intent || {};
        const quality = data.quality || {};
        const totalClicks = (intent.curious || 0) + (intent.interested || 0) + (intent.engaged || 0);

        const rows = [
            ['Category', 'Key', 'Value'],
            ['Summary', 'Total Clicks', totalClicks],
            ['Summary', 'Human Traffic', quality.human || 0],
            ['Summary', 'Suspicious Activity', quality.suspicious || 0],
        ];

        // Regional data (Continents)
        if (Array.isArray(data.region)) {
            data.region.forEach(r => {
                rows.push(['Continent', r.location, r.count]);
            });
        }

        // Country data
        if (Array.isArray(data.country)) {
            data.country.forEach(c => {
                rows.push(['Country', c.country, c.count]);
            });
        }

        // City data
        if (Array.isArray(data.cities)) {
            data.cities.forEach(c => {
                const cityName = c.city ? String(c.city).trim() : '';
                const countryName = c.country ? String(c.country).trim() : '';
                if (!cityName && !countryName) return;
                const cityLabel =
                    cityName && countryName
                        ? `${cityName}, ${countryName}`
                        : (cityName || countryName);
                rows.push(['City', cityLabel, c.count]);
            });
        }

        // Device data
        if (Array.isArray(data.device)) {
            data.device.forEach(d => {
                rows.push(['Device', d.device, d.count]);
            });
        }

        // ISP data
        if (Array.isArray(data.isp)) {
            data.isp.forEach(i => {
                rows.push(['ISP', i.provider, i.count]);
            });
        }

        // Hourly data (analytics() emits raw UTC hours)
        if (Array.isArray(data.hourly)) {
            data.hourly.forEach(h => {
                rows.push(['Hourly (UTC)', `${h.hour}:00`, h.count]);
            });
        }

        if (Array.isArray(data.referrer)) {
            data.referrer.forEach(r => {
                rows.push(['Referrer', r.label, r.count]);
            });
        }

        if (Array.isArray(data.browser)) {
            data.browser.forEach(b => {
                rows.push(['Browser', b.label, b.count]);
            });
        }

        if (Array.isArray(data.os)) {
            data.os.forEach(o => {
                rows.push(['OS', o.label, o.count]);
            });
        }

        // Daily data
        if (Array.isArray(data.daily)) {
            data.daily.forEach(d => {
                rows.push(['Daily Pattern', d.day, d.count]);
            });
        }

        const csvContent = rows
            .map(row => row.map(escapeCsvField).join(','))
            .join('\r\n');
        const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.setAttribute('href', url);
        link.setAttribute('download', 'analytics_report.csv');
        document.body.appendChild(link);
        try {
            link.click();
        } finally {
            document.body.removeChild(link);
            window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
    };

    // 11. Referrer, Browser, and OS Breakdowns
    function renderBreakdownCard(canvasId, tableBodyId, items, emptyMessage, chartType) {
        const rows = Array.isArray(items) ? items : [];
        const tbody = document.getElementById(tableBodyId);
        if (tbody) {
            tbody.textContent = '';
            if (rows.length === 0) {
                const tr = document.createElement('tr');
                const td = document.createElement('td');
                td.colSpan = 2;
                td.className = 'text-center text-muted py-2';
                td.textContent = emptyMessage;
                tr.appendChild(td);
                tbody.appendChild(tr);
            } else {
                rows.forEach(item => {
                    const tr = document.createElement('tr');
                    const tdLabel = document.createElement('td');
                    tdLabel.className = 'ps-2 text-truncate';
                    tdLabel.style.maxWidth = '160px';
                    tdLabel.textContent = item.label || 'Unknown';
                    tdLabel.title = item.label || 'Unknown';

                    const tdCount = document.createElement('td');
                    tdCount.className = 'text-end pe-2 fw-bold';
                    tdCount.textContent = String(item.count ?? 0);

                    tr.appendChild(tdLabel);
                    tr.appendChild(tdCount);
                    tbody.appendChild(tr);
                });
            }
        }

        const canvas = document.getElementById(canvasId);
        if (!canvas) return;
        const labels = rows.length > 0 ? rows.map(r => r.label || 'Unknown') : [emptyMessage];
        const counts = rows.length > 0 ? rows.map(r => r.count) : [1];
        const palette = [
            'rgba(37, 99, 235, 0.85)',
            'rgba(14, 165, 233, 0.85)',
            'rgba(16, 185, 129, 0.85)',
            'rgba(245, 158, 11, 0.85)',
            'rgba(139, 92, 246, 0.85)',
            'rgba(239, 68, 68, 0.85)',
            'rgba(100, 116, 139, 0.85)'
        ];

        new Chart(canvas, {
            type: chartType,
            data: {
                labels: labels,
                datasets: [{
                    label: 'Clicks',
                    data: counts,
                    backgroundColor: rows.length > 0 ? palette : ['rgba(203, 213, 225, 0.6)'],
                    borderWidth: chartType === 'doughnut' ? 2 : 0,
                    borderColor: '#ffffff'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: chartType === 'doughnut',
                        position: 'bottom',
                        labels: { boxWidth: 10, padding: 8 }
                    }
                },
                scales: chartType === 'bar' ? {
                    y: { beginAtZero: true, ticks: { precision: 0 } },
                    x: { ticks: { autoSkip: false } }
                } : undefined
            }
        });
    }

    renderBreakdownCard('referrerChart', 'referrerTableBody', data.referrer, 'No referrer data yet', 'bar');
    renderBreakdownCard('browserChart', 'browserTableBody', data.browser, 'No browser data yet', 'doughnut');
    renderBreakdownCard('osChart', 'osTableBody', data.os, 'No OS data yet', 'doughnut');
});