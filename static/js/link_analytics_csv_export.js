(function (window, document) {
    'use strict';

    const activeButtons = new WeakSet();

    function sanitizeFilenamePart(value, fallback) {
        const cleaned = String(value || '')
            .replace(/[^A-Za-z0-9_-]+/g, '-')
            .replace(/^-+|-+$/g, '');
        return cleaned || fallback || 'link';
    }

    function parseContentDispositionFilename(headerValue) {
        if (!headerValue || typeof headerValue !== 'string') {
            return null;
        }
        const quotedMatch = /filename="([^"]+)"/i.exec(headerValue);
        if (quotedMatch && quotedMatch[1]) {
            return quotedMatch[1].trim();
        }
        const plainMatch = /filename=([^;\s]+)/i.exec(headerValue);
        if (plainMatch && plainMatch[1]) {
            return plainMatch[1].trim();
        }
        return null;
    }

    function notifyUser(message, type) {
        if (typeof window.showToast === 'function') {
            window.showToast(message, type || 'info');
            return;
        }

        const alertEl = document.createElement('div');
        alertEl.className = `alert alert-${type || 'info'} alert-dismissible fade show position-fixed`;
        alertEl.setAttribute('role', type === 'danger' ? 'alert' : 'status');
        alertEl.style.cssText = 'top: 20px; right: 20px; z-index: 9999; min-width: 280px;';

        const textNode = document.createTextNode(String(message || ''));
        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'btn-close';
        closeBtn.setAttribute('data-bs-dismiss', 'alert');
        closeBtn.setAttribute('aria-label', 'Close');
        closeBtn.addEventListener('click', function () {
            if (alertEl.parentNode) {
                alertEl.parentNode.removeChild(alertEl);
            }
        });

        alertEl.appendChild(textNode);
        alertEl.appendChild(closeBtn);
        document.body.appendChild(alertEl);

        window.setTimeout(function () {
            if (alertEl.parentNode) {
                alertEl.parentNode.removeChild(alertEl);
            }
        }, 5000);
    }

    function setLoadingState(button, hasLabel) {
        const originalNodes = Array.from(button.childNodes);
        const spinner = document.createElement('span');
        spinner.className = 'spinner-border spinner-border-sm';
        spinner.setAttribute('role', 'status');
        spinner.setAttribute('aria-hidden', 'true');

        button.disabled = true;
        button.setAttribute('aria-busy', 'true');
        button.dataset.exporting = 'true';

        if (hasLabel) {
            const label = document.createElement('span');
            label.className = 'ms-1';
            label.textContent = 'Exporting...';
            button.replaceChildren(spinner, label);
        } else {
            button.replaceChildren(spinner);
        }

        return function restore() {
            button.replaceChildren(...originalNodes);
            button.disabled = false;
            button.removeAttribute('aria-busy');
            delete button.dataset.exporting;
        };
    }

    function triggerBlobDownload(blob, filename) {
        const objectUrl = window.URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = objectUrl;
        link.setAttribute('download', filename);
        link.style.display = 'none';
        document.body.appendChild(link);
        try {
            link.click();
        } finally {
            if (link.parentNode) {
                link.parentNode.removeChild(link);
            }
            window.setTimeout(function () {
                window.URL.revokeObjectURL(objectUrl);
            }, 1000);
        }
    }

    async function extractErrorMessage(response) {
        const contentType = (response.headers && response.headers.get('Content-Type')) || '';
        if (contentType.toLowerCase().includes('application/json')) {
            try {
                const payload = await response.json();
                if (payload && typeof payload.error === 'string' && payload.error.trim()) {
                    return payload.error.trim();
                }
                if (payload && typeof payload.message === 'string' && payload.message.trim()) {
                    return payload.message.trim();
                }
            } catch (_err) {
                // Fall through to status-based default message.
            }
        }
        if (response.status === 401) {
            return 'Please log in to export link analytics.';
        }
        if (response.status === 403) {
            return 'You do not have permission to export analytics for this link.';
        }
        if (response.status === 404) {
            return 'Link not found.';
        }
        return 'Failed to export link analytics CSV. Please try again.';
    }

    async function exportLinkAnalyticsCsv(button) {
        if (!button || activeButtons.has(button) || button.disabled || button.dataset.exporting === 'true') {
            return { ok: false, skipped: true };
        }

        const code = (button.dataset && button.dataset.exportCode) || '';
        const exportUrl =
            (button.dataset && button.dataset.exportUrl) ||
            (code ? `/api/links/${encodeURIComponent(code)}/export-csv` : '');

        if (!exportUrl) {
            notifyUser('Unable to determine export URL for this link.', 'danger');
            return { ok: false, error: 'missing-url' };
        }

        const hasVisibleLabel = Boolean((button.textContent || '').trim());
        activeButtons.add(button);
        const restoreButton = setLoadingState(button, hasVisibleLabel);

        try {
            const response = await window.fetch(exportUrl, {
                method: 'GET',
                credentials: 'same-origin',
                headers: {
                    Accept: 'text/csv, application/json',
                },
            });

            if (!response.ok) {
                const errorMessage = await extractErrorMessage(response);
                notifyUser(errorMessage, 'danger');
                return { ok: false, status: response.status, error: errorMessage };
            }

            const contentType = (response.headers && response.headers.get('Content-Type')) || '';
            if (contentType && !contentType.toLowerCase().includes('text/csv')) {
                const errorMessage = 'Unexpected response while exporting analytics CSV.';
                notifyUser(errorMessage, 'danger');
                return { ok: false, error: errorMessage };
            }

            const csvText = await response.text();
            const disposition = response.headers && response.headers.get('Content-Disposition');
            const fallbackFilename = `link-analytics-${sanitizeFilenamePart(code, 'export')}.csv`;
            const filename = parseContentDispositionFilename(disposition) || fallbackFilename;

            const blob = new window.Blob([csvText], { type: 'text/csv;charset=utf-8;' });
            triggerBlobDownload(blob, filename);
            notifyUser(`Exported ${filename}`, 'success');
            return { ok: true, filename: filename };
        } catch (_err) {
            const errorMessage = 'Network error while exporting link analytics CSV. Please try again.';
            notifyUser(errorMessage, 'danger');
            return { ok: false, error: errorMessage };
        } finally {
            activeButtons.delete(button);
            restoreButton();
        }
    }

    function bindExportButtons(root) {
        const target = root || document;
        target.addEventListener('click', function (event) {
            const btn = event.target && typeof event.target.closest === 'function'
                ? event.target.closest('.export-link-analytics-csv-btn')
                : null;
            if (!btn) {
                return;
            }
            event.preventDefault();
            exportLinkAnalyticsCsv(btn);
        });
    }

    if (document && typeof document.addEventListener === 'function') {
        bindExportButtons(document);
    }

    window.LinkAnalyticsCsvExport = {
        exportLinkAnalyticsCsv: exportLinkAnalyticsCsv,
        parseContentDispositionFilename: parseContentDispositionFilename,
        sanitizeFilenamePart: sanitizeFilenamePart,
        bindExportButtons: bindExportButtons,
    };
})(window, document);
