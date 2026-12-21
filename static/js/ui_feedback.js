(function (window, document) {
    'use strict';

    const TOAST_CONTAINER_ID = 'sli-toast-container';
    const DEFAULT_DELAY_MS = 4000;

    const TYPE_CONFIG = {
        success: {
            bgClass: 'text-bg-success',
            icon: 'bi-check-circle-fill',
            role: 'status',
            live: 'polite',
            label: 'Success'
        },
        info: {
            bgClass: 'text-bg-primary',
            icon: 'bi-info-circle-fill',
            role: 'status',
            live: 'polite',
            label: 'Info'
        },
        warning: {
            bgClass: 'text-bg-warning',
            icon: 'bi-exclamation-triangle-fill',
            role: 'status',
            live: 'polite',
            label: 'Warning'
        },
        danger: {
            bgClass: 'text-bg-danger',
            icon: 'bi-x-circle-fill',
            role: 'alert',
            live: 'assertive',
            label: 'Error'
        },
        error: {
            bgClass: 'text-bg-danger',
            icon: 'bi-x-circle-fill',
            role: 'alert',
            live: 'assertive',
            label: 'Error'
        }
    };

    function getOrCreateToastContainer() {
        let container = document.getElementById(TOAST_CONTAINER_ID);
        if (!container) {
            container = document.createElement('div');
            container.id = TOAST_CONTAINER_ID;
            container.className = 'toast-container position-fixed top-0 end-0 p-3';
            container.style.zIndex = '1090';
            container.setAttribute('aria-live', 'polite');
            container.setAttribute('aria-atomic', 'false');
            document.body.appendChild(container);
        }
        return container;
    }

    function showToast(message, type, options) {
        const opts = options || {};
        const config = TYPE_CONFIG[type] || TYPE_CONFIG.info;
        const delay = typeof opts.delay === 'number' ? opts.delay : DEFAULT_DELAY_MS;
        const container = getOrCreateToastContainer();

        const toastEl = document.createElement('div');
        toastEl.className = `toast align-items-center border-0 shadow-sm ${config.bgClass}`;
        toastEl.setAttribute('role', config.role);
        toastEl.setAttribute('aria-live', config.live);
        toastEl.setAttribute('aria-atomic', 'true');

        const wrapper = document.createElement('div');
        wrapper.className = 'd-flex';

        const body = document.createElement('div');
        body.className = 'toast-body d-flex align-items-center gap-2';

        const icon = document.createElement('i');
        icon.className = `bi ${config.icon} flex-shrink-0`;
        icon.setAttribute('aria-hidden', 'true');

        const text = document.createElement('span');
        text.textContent = String(message || config.label);

        body.appendChild(icon);
        body.appendChild(text);

        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = type === 'warning' ? 'btn-close me-2 m-auto' : 'btn-close btn-close-white me-2 m-auto';
        closeBtn.setAttribute('data-bs-dismiss', 'toast');
        closeBtn.setAttribute('aria-label', 'Close notification');

        wrapper.appendChild(body);
        wrapper.appendChild(closeBtn);
        toastEl.appendChild(wrapper);
        container.appendChild(toastEl);

        if (window.bootstrap && typeof window.bootstrap.Toast === 'function') {
            const toast = new window.bootstrap.Toast(toastEl, {
                autohide: opts.autohide !== false,
                delay: delay
            });
            toastEl.addEventListener('hidden.bs.toast', function () {
                toastEl.remove();
            });
            toast.show();
            return toast;
        }

        // Fallback if Bootstrap JS has not loaded yet: still non-blocking.
        toastEl.classList.add('show');
        closeBtn.addEventListener('click', function () {
            toastEl.remove();
        });
        if (opts.autohide !== false) {
            setTimeout(function () {
                toastEl.remove();
            }, delay);
        }
        return null;
    }

    function fallbackExecCommandCopy(text) {
        const textArea = document.createElement('textarea');
        textArea.value = text;
        textArea.setAttribute('readonly', '');
        textArea.style.position = 'fixed';
        textArea.style.top = '-9999px';
        textArea.style.left = '-9999px';
        textArea.style.opacity = '0';

        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        textArea.setSelectionRange(0, text.length);

        let copied = false;
        try {
            copied = document.execCommand('copy');
        } catch (err) {
            copied = false;
        } finally {
            document.body.removeChild(textArea);
        }
        return copied;
    }

    async function copyTextToClipboard(text, options) {
        const opts = options || {};
        const value = typeof text === 'string' ? text : String(text || '');
        const successMessage = opts.successMessage || 'Copied to clipboard.';
        const showNotification = opts.showToast !== false;

        if (!value) {
            if (showNotification) {
                showToast(opts.emptyMessage || 'Nothing to copy.', 'warning');
            }
            return { ok: false, reason: 'empty' };
        }

        // 1. Prefer modern Clipboard API in secure contexts.
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && window.isSecureContext) {
            try {
                await navigator.clipboard.writeText(value);
                if (showNotification) {
                    showToast(successMessage, 'success');
                }
                return { ok: true, method: 'clipboard-api' };
            } catch (err) {
                const isPermissionError = err && (err.name === 'NotAllowedError' || err.name === 'SecurityError');
                // Try fallback before failing.
                if (fallbackExecCommandCopy(value)) {
                    if (showNotification) {
                        showToast(successMessage, 'success');
                    }
                    return { ok: true, method: 'exec-command-fallback' };
                }
                if (showNotification) {
                    const errorMessage = isPermissionError
                        ? 'Clipboard permission denied. Please copy manually.'
                        : (opts.errorMessage || 'Failed to copy to clipboard. Please copy manually.');
                    showToast(errorMessage, isPermissionError ? 'warning' : 'danger');
                }
                return { ok: false, reason: isPermissionError ? 'permission-denied' : 'failed', error: err };
            }
        }

        // 2. Fallback for non-secure contexts or browsers without Clipboard API.
        if (fallbackExecCommandCopy(value)) {
            if (showNotification) {
                showToast(successMessage, 'success');
            }
            return { ok: true, method: 'exec-command' };
        }

        if (showNotification) {
            showToast('Clipboard API unavailable. Please copy manually.', 'warning');
        }
        return { ok: false, reason: 'unavailable' };
    }

    window.showToast = showToast;
    window.copyTextToClipboard = copyTextToClipboard;
})(window, document);
