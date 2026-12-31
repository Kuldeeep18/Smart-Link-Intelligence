function showDeleteAccountModal() {
    const modal = new bootstrap.Modal(document.getElementById('deleteAccountModal'));
    modal.show();
}

// Form validation
document.addEventListener('DOMContentLoaded', function () {
    const forms = document.querySelectorAll('form');
    forms.forEach(form => {
        if (form.id === 'ddosWebhookForm') return;
        form.addEventListener('submit', function (event) {
            if (!form.checkValidity()) {
                event.preventDefault();
                event.stopPropagation();
            }
            form.classList.add('was-validated');
        });
    });

    const webhookForm = document.getElementById('ddosWebhookForm');
    if (!webhookForm) return;

    const urlInput = document.getElementById('webhookUrl');
    const secretInput = document.getElementById('webhookSecret');
    const enabledInput = document.getElementById('webhookEnabled');
    const secretBadge = document.getElementById('webhookSecretBadge');
    const feedback = document.getElementById('webhookFeedback');
    const testBtn = document.getElementById('testWebhookBtn');
    const deleteBtn = document.getElementById('deleteWebhookBtn');

    function showFeedback(message, kind) {
        if (!feedback) return;
        feedback.textContent = message;
        feedback.className = 'alert small alert-' + kind;
    }

    function applyWebhookState(cfg) {
        if (!cfg) return;
        if (urlInput) urlInput.value = cfg.url || '';
        if (enabledInput) enabledInput.checked = Boolean(cfg.enabled);
        if (secretInput) {
            secretInput.value = '';
            secretInput.placeholder = cfg.has_secret
                ? 'Configured — leave blank to keep current secret'
                : 'Enter at least 16 characters';
        }
        if (secretBadge) {
            secretBadge.textContent = cfg.has_secret ? 'Secret configured' : 'No secret set';
            secretBadge.className = 'badge ' + (cfg.has_secret ? 'bg-success' : 'bg-secondary');
        }
    }

    webhookForm.addEventListener('submit', async function (event) {
        event.preventDefault();
        const payload = {
            url: urlInput ? urlInput.value.trim() : '',
            enabled: enabledInput ? enabledInput.checked : false,
        };
        if (secretInput && secretInput.value.trim()) {
            payload.secret = secretInput.value.trim();
        }
        try {
            const resp = await fetch('/settings/webhook', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            const data = await resp.json();
            if (!resp.ok || !data.success) {
                showFeedback(data.error || 'Could not save webhook settings.', 'danger');
                return;
            }
            applyWebhookState(data.webhook);
            showFeedback(data.message || 'Webhook settings saved.', 'success');
        } catch (_err) {
            showFeedback('Network error while saving webhook settings.', 'danger');
        }
    });

    if (testBtn) {
        testBtn.addEventListener('click', async function () {
            testBtn.disabled = true;
            try {
                const resp = await fetch('/settings/webhook/test', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                });
                const data = await resp.json();
                if (!resp.ok || !data.success) {
                    showFeedback(data.error || 'Test webhook delivery failed.', 'danger');
                    return;
                }
                showFeedback(data.message || 'Test webhook delivered.', 'success');
            } catch (_err) {
                showFeedback('Network error while sending test webhook.', 'danger');
            } finally {
                testBtn.disabled = false;
            }
        });
    }

    if (deleteBtn) {
        deleteBtn.addEventListener('click', async function () {
            deleteBtn.disabled = true;
            try {
                const resp = await fetch('/settings/webhook', { method: 'DELETE' });
                const data = await resp.json();
                if (!resp.ok || !data.success) {
                    showFeedback(data.error || 'Could not remove webhook settings.', 'danger');
                    return;
                }
                applyWebhookState(data.webhook);
                showFeedback(data.message || 'Webhook settings removed.', 'info');
            } catch (_err) {
                showFeedback('Network error while removing webhook settings.', 'danger');
            } finally {
                deleteBtn.disabled = false;
            }
        });
    }
});
