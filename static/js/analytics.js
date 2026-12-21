/**
 * Smart Link Intelligence - Analytics Overview actions
 * Handles Excel export, link deletion, pause/resume, and link editing.
 */

function exportToExcel() {
    const exportBtn = document.getElementById('exportExcelBtn');
    if (!exportBtn) return;

    const originalText = exportBtn.innerHTML;
    exportBtn.innerHTML = '<i class="bi bi-hourglass-split me-2"></i>Generating Excel...';
    exportBtn.disabled = true;
    window.location.href = '/analytics-overview/export-excel';

    window.setTimeout(() => {
        exportBtn.innerHTML = originalText;
        exportBtn.disabled = false;/**
 * Smart Link Intelligence - Analytics Overview actions
 * Handles Excel export, link deletion, pause/resume, and link editing.
 */

function exportToExcel() {
    const exportBtn = document.getElementById('exportExcelBtn');
    if (!exportBtn) return;

    const originalText = exportBtn.innerHTML;
    exportBtn.innerHTML = '<i class="bi bi-hourglass-split me-2"></i>Generating Excel...';
    exportBtn.disabled = true;
    window.location.href = '/analytics-overview/export-excel';

    window.setTimeout(() => {
        exportBtn.innerHTML = originalText;
        exportBtn.disabled = false;
    }, 2000);
}

function getRequestHeaders() {
    const headers = { 'Content-Type': 'application/json' };
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    if (csrfMeta && csrfMeta.content) {
        headers['X-CSRFToken'] = csrfMeta.content;
    }
    return headers;
}

function deleteLink(linkId, linkCode, deleteBtn) {
    if (!confirm(`Are you sure you want to delete the link "${linkCode}"?\n\nThis action cannot be undone and will delete:\n• The smart link\n• All analytics data\n• All visitor history\n\nClick OK to confirm deletion.`)) {
        return;
    }

    const originalContent = deleteBtn.innerHTML;
    deleteBtn.innerHTML = '<i class="bi bi-hourglass-split"></i>';
    deleteBtn.disabled = true;

    fetch(`/delete-link/${encodeURIComponent(linkId)}`, {
        method: 'POST',
        headers: getRequestHeaders()
    })
        .then(async response => {
            const data = await response.json();
            if (!response.ok && data.success !== false) {
                throw new Error(data.message || 'Unable to delete this link.');
            }
            return data;
        })
        .then(data => {
            if (!data.success) throw new Error(data.message || 'Unable to delete this link.');

            showAlert('success', data.message || 'Link deleted successfully.');
            const row = deleteBtn.closest('tr');
            if (!row) return;

            row.style.transition = 'opacity 0.3s ease';
            row.style.opacity = '0';
            window.setTimeout(() => {
                row.remove();
                updateSerialNumbers();
                const tbody = document.querySelector('tbody');
                if (tbody && tbody.children.length === 0) location.reload();
            }, 300);
        })
        .catch(error => {
            console.error('Delete link error:', error);
            showAlert('danger', error.message || 'An error occurred while deleting the link. Please try again.');
            deleteBtn.innerHTML = originalContent;
            deleteBtn.disabled = false;
        });
}

function toggleLink(linkId, toggleBtn) {
    const originalContent = toggleBtn.innerHTML;
    toggleBtn.disabled = true;
    toggleBtn.innerHTML = '<span class="spinner-border spinner-border-sm" aria-hidden="true"></span>';

    fetch(`/toggle-link/${encodeURIComponent(linkId)}`, {
        method: 'POST',
        headers: getRequestHeaders()
    })
        .then(async response => {
            const data = await response.json();
            if (!response.ok || !data.success) {
                throw new Error(data.message || 'Unable to change link status.');
            }
            return data;
        })
        .then(data => {
            showAlert('success', data.message || `Link ${String(data.state || '').toLowerCase()} successfully.`);
            const row = toggleBtn.closest('tr');
            if (row) {
                const stateCell = row.querySelector('[data-link-state]');
                if (stateCell) {
                    stateCell.textContent = data.state;
                    stateCell.className = `badge ${data.state === 'Paused' ? 'bg-secondary' : 'bg-success'}`;
                }
            }
            window.setTimeout(() => location.reload(), 700);
        })
        .catch(error => {
            console.error('Toggle link error:', error);
            showAlert('danger', error.message || 'An error occurred while changing the link status.');
            toggleBtn.innerHTML = originalContent;
            toggleBtn.disabled = false;
        });
}

function updateSerialNumbers() {
    document.querySelectorAll('tbody tr').forEach((row, index) => {
        const serialCell = row.querySelector('td:first-child span');
        if (serialCell) serialCell.textContent = index + 1;
    });
}

function showAlert(type, message) {
    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type} alert-dismissible fade show position-fixed`;
    alertDiv.style.cssText = 'top: 20px; right: 20px; z-index: 9999; min-width: 300px; max-width: min(90vw, 520px);';

    const messageNode = document.createElement('span');
    messageNode.textContent = String(message || '');
    alertDiv.appendChild(messageNode);

    const closeButton = document.createElement('button');
    closeButton.type = 'button';
    closeButton.className = 'btn-close';
    closeButton.setAttribute('data-bs-dismiss', 'alert');
    closeButton.setAttribute('aria-label', 'Close');
    alertDiv.appendChild(closeButton);

    document.body.appendChild(alertDiv);
    window.setTimeout(() => alertDiv.remove(), 5000);
}

function setInputValue(id, value) {
    const input = document.getElementById(id);
    if (input) input.value = value == null ? '' : value;
}

function getInputValue(id) {
    const input = document.getElementById(id);
    return input ? input.value.trim() : '';
}

function openEditLinkModal(editBtn) {
    const fields = {
        editLinkId: editBtn.dataset.linkId,
        editPrimaryUrl: editBtn.dataset.primaryUrl,
        editReturningUrl: editBtn.dataset.returningUrl,
        editCtaUrl: editBtn.dataset.ctaUrl,
        editPreviewTitle: editBtn.dataset.previewTitle,
        editPreviewDescription: editBtn.dataset.previewDescription,
        editPreviewImage: editBtn.dataset.previewImage,
        editBehaviorRuleId: editBtn.dataset.behaviorRuleId,
        editSecurityProfileId: editBtn.dataset.securityProfileId,
        editExpiresAt: editBtn.dataset.expiresAt
    };

    Object.entries(fields).forEach(([id, value]) => setInputValue(id, value));

    const codeLabel = document.getElementById('modalLinkCode');
    if (codeLabel) codeLabel.textContent = editBtn.dataset.linkCode || '';

    setInputValue('editPassword', '');

    const ruleSelect = document.getElementById('editBehaviorRule');
    if (ruleSelect) {
        ruleSelect.value = editBtn.dataset.behaviorRule || 'standard';
        ruleSelect.dispatchEvent(new Event('change'));
    }

    const modalElement = document.getElementById('editLinkModal');
    if (modalElement && window.bootstrap) {
        window.bootstrap.Modal.getOrCreateInstance(modalElement).show();
    }
}

function saveLinkChanges(saveBtn) {
    const linkId = getInputValue('editLinkId');
    const primaryUrl = getInputValue('editPrimaryUrl');
    const returningUrl = getInputValue('editReturningUrl');
    const ctaUrl = getInputValue('editCtaUrl');
    const behaviorRule = getInputValue('editBehaviorRule') || 'standard';

    if (!linkId || !primaryUrl) {
        showAlert('danger', 'Link ID and primary URL are required.');
        return;
    }

    if (behaviorRule === 'progression' && (!returningUrl || !ctaUrl)) {
        showAlert('danger', 'Returning URL and CTA URL are required for Progressive Redirect.');
        return;
    }

    const payload = {
        id: linkId,
        primary_url: primaryUrl,
        returning_url: returningUrl,
        cta_url: ctaUrl,
        behavior_rule: behaviorRule,
        password: getInputValue('editPassword'),
        preview_title: getInputValue('editPreviewTitle'),
        preview_description: getInputValue('editPreviewDescription'),
        preview_image: getInputValue('editPreviewImage'),
        behavior_rule_id: getInputValue('editBehaviorRuleId') || null,
        security_profile_id: getInputValue('editSecurityProfileId') || null,
        expires_at: getInputValue('editExpiresAt') || null
    };

    const originalContent = saveBtn.innerHTML;
    saveBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" aria-hidden="true"></span>Saving...';
    saveBtn.disabled = true;

    fetch('/update-link', {
        method: 'POST',
        headers: getRequestHeaders(),
        body: JSON.stringify(payload)
    })
        .then(async response => {
            const data = await response.json();
            if (!response.ok || !data.success) {
                throw new Error(data.message || 'Unable to update this link.');
            }
            return data;
        })
        .then(data => {
            showAlert('success', data.message || 'Link updated successfully.');
            window.setTimeout(() => location.reload(), 800);
        })
        .catch(error => {
            console.error('Update link error:', error);
            showAlert('danger', error.message || 'An error occurred while updating the link.');
            saveBtn.innerHTML = originalContent;
            saveBtn.disabled = false;
        });
}

// Initialize event handlers after the analytics overview has loaded.
document.addEventListener('DOMContentLoaded', function () {
    document.addEventListener('click', function (event) {
        const deleteBtn = event.target.closest('.delete-link-btn');
        if (deleteBtn) {
            deleteLink(deleteBtn.dataset.linkId, deleteBtn.dataset.linkCode, deleteBtn);
            return;
        }

        const toggleBtn = event.target.closest('.toggle-link-btn');
        if (toggleBtn) {
            toggleLink(toggleBtn.dataset.linkId, toggleBtn);
            return;
        }

        const editBtn = event.target.closest('.edit-link-btn');
        if (editBtn) openEditLinkModal(editBtn);
    });

    const ruleSelect = document.getElementById('editBehaviorRule');
    if (ruleSelect) {
        ruleSelect.addEventListener('change', function () {
            const progressiveFields = document.getElementById('progressiveFields');
            const passwordFields = document.getElementById('passwordFields');
            if (progressiveFields) progressiveFields.style.display = this.value === 'progression' ? 'block' : 'none';
            if (passwordFields) passwordFields.style.display = this.value === 'password_protected' ? 'block' : 'none';
        });
    }

    const saveBtn = document.getElementById('saveLinkBtn');
    if (saveBtn) saveBtn.addEventListener('click', () => saveLinkChanges(saveBtn));
});
    }, 2000);
}

function getRequestHeaders() {
    const headers = { 'Content-Type': 'application/json' };
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    if (csrfMeta && csrfMeta.content) {
        headers['X-CSRFToken'] = csrfMeta.content;
    }
    return headers;
}

function deleteLink(linkId, linkCode, deleteBtn) {
    if (!confirm(`Are you sure you want to delete the link "${linkCode}"?\n\nThis action cannot be undone and will delete:\n• The smart link\n• All analytics data\n• All visitor history\n\nClick OK to confirm deletion.`)) {
        return;
    }

    const originalContent = deleteBtn.innerHTML;
    deleteBtn.innerHTML = '<i class="bi bi-hourglass-split"></i>';
    deleteBtn.disabled = true;

    fetch(`/delete-link/${encodeURIComponent(linkId)}`, {
        method: 'POST',
        headers: getRequestHeaders()
    })
        .then(async response => {
            const data = await response.json();
            if (!response.ok && data.success !== false) {
                throw new Error(data.message || 'Unable to delete this link.');
            }
            return data;
        })
        .then(data => {
            if (!data.success) throw new Error(data.message || 'Unable to delete this link.');

            showAlert('success', data.message || 'Link deleted successfully.');
            const row = deleteBtn.closest('tr');
            if (!row) return;

            row.style.transition = 'opacity 0.3s ease';
            row.style.opacity = '0';
            window.setTimeout(() => {
                row.remove();
                updateSerialNumbers();
                const tbody = document.querySelector('tbody');
                if (tbody && tbody.children.length === 0) location.reload();
            }, 300);
        })
        .catch(error => {
            console.error('Delete link error:', error);
            showAlert('danger', error.message || 'An error occurred while deleting the link. Please try again.');
            deleteBtn.innerHTML = originalContent;
            deleteBtn.disabled = false;
        });
}

function toggleLink(linkId, toggleBtn) {
    const originalContent = toggleBtn.innerHTML;
    toggleBtn.disabled = true;
    toggleBtn.innerHTML = '<span class="spinner-border spinner-border-sm" aria-hidden="true"></span>';

    fetch(`/toggle-link/${encodeURIComponent(linkId)}`, {
        method: 'POST',
        headers: getRequestHeaders()
    })
        .then(async response => {
            const data = await response.json();
            if (!response.ok || !data.success) {
                throw new Error(data.message || 'Unable to change link status.');
            }
            return data;
        })
        .then(data => {
            showAlert('success', data.message || `Link ${String(data.state || '').toLowerCase()} successfully.`);
            const row = toggleBtn.closest('tr');
            if (row) {
                const stateCell = row.querySelector('[data-link-state]');
                if (stateCell) {
                    stateCell.textContent = data.state;
                    stateCell.className = `badge ${data.state === 'Paused' ? 'bg-secondary' : 'bg-success'}`;
                }
            }
            window.setTimeout(() => location.reload(), 700);
        })
        .catch(error => {
            console.error('Toggle link error:', error);
            showAlert('danger', error.message || 'An error occurred while changing the link status.');
            toggleBtn.innerHTML = originalContent;
            toggleBtn.disabled = false;
        });
}

function updateSerialNumbers() {
    document.querySelectorAll('tbody tr').forEach((row, index) => {
        const serialCell = row.querySelector('td:first-child span');
        if (serialCell) serialCell.textContent = index + 1;
    });
}

function showAlert(type, message) {
    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type} alert-dismissible fade show position-fixed`;
    alertDiv.style.cssText = 'top: 20px; right: 20px; z-index: 9999; min-width: 300px; max-width: min(90vw, 520px);';

    const messageNode = document.createElement('span');
    messageNode.textContent = String(message || '');
    alertDiv.appendChild(messageNode);

    const closeButton = document.createElement('button');
    closeButton.type = 'button';
    closeButton.className = 'btn-close';
    closeButton.setAttribute('data-bs-dismiss', 'alert');
    closeButton.setAttribute('aria-label', 'Close');
    alertDiv.appendChild(closeButton);

    document.body.appendChild(alertDiv);
    window.setTimeout(() => alertDiv.remove(), 5000);
}

function setInputValue(id, value) {
    const input = document.getElementById(id);
    if (input) input.value = value == null ? '' : value;
}

function getInputValue(id) {
    const input = document.getElementById(id);
    return input ? input.value.trim() : '';
}

function openEditLinkModal(editBtn) {
    const fields = {
        editLinkId: editBtn.dataset.linkId,
        editPrimaryUrl: editBtn.dataset.primaryUrl,
        editReturningUrl: editBtn.dataset.returningUrl,
        editCtaUrl: editBtn.dataset.ctaUrl,
        editPreviewTitle: editBtn.dataset.previewTitle,
        editPreviewDescription: editBtn.dataset.previewDescription,
        editPreviewImage: editBtn.dataset.previewImage,
        editBehaviorRuleId: editBtn.dataset.behaviorRuleId,
        editSecurityProfileId: editBtn.dataset.securityProfileId,
        editExpiresAt: editBtn.dataset.expiresAt
    };

    Object.entries(fields).forEach(([id, value]) => setInputValue(id, value));

    const codeLabel = document.getElementById('modalLinkCode');
    if (codeLabel) codeLabel.textContent = editBtn.dataset.linkCode || '';

    setInputValue('editPassword', '');

    const ruleSelect = document.getElementById('editBehaviorRule');
    if (ruleSelect) {
        ruleSelect.value = editBtn.dataset.behaviorRule || 'standard';
        ruleSelect.dispatchEvent(new Event('change'));
    }

    const modalElement = document.getElementById('editLinkModal');
    if (modalElement && window.bootstrap) {
        window.bootstrap.Modal.getOrCreateInstance(modalElement).show();
    }
}

function saveLinkChanges(saveBtn) {
    const linkId = getInputValue('editLinkId');
    const primaryUrl = getInputValue('editPrimaryUrl');
    const returningUrl = getInputValue('editReturningUrl');
    const ctaUrl = getInputValue('editCtaUrl');
    const behaviorRule = getInputValue('editBehaviorRule') || 'standard';

    if (!linkId || !primaryUrl) {
        showAlert('danger', 'Link ID and primary URL are required.');
        return;
    }

    if (behaviorRule === 'progression' && (!returningUrl || !ctaUrl)) {
        showAlert('danger', 'Returning URL and CTA URL are required for Progressive Redirect.');
        return;
    }

    const payload = {
        id: linkId,
        primary_url: primaryUrl,
        returning_url: returningUrl,
        cta_url: ctaUrl,
        behavior_rule: behaviorRule,
        password: getInputValue('editPassword'),
        preview_title: getInputValue('editPreviewTitle'),
        preview_description: getInputValue('editPreviewDescription'),
        preview_image: getInputValue('editPreviewImage'),
        behavior_rule_id: getInputValue('editBehaviorRuleId') || null,
        security_profile_id: getInputValue('editSecurityProfileId') || null,
        expires_at: getInputValue('editExpiresAt') || null
    };

    const originalContent = saveBtn.innerHTML;
    saveBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" aria-hidden="true"></span>Saving...';
    saveBtn.disabled = true;

    fetch('/update-link', {
        method: 'POST',
        headers: getRequestHeaders(),
        body: JSON.stringify(payload)
    })
        .then(async response => {
            const data = await response.json();
            if (!response.ok || !data.success) {
                throw new Error(data.message || 'Unable to update this link.');
            }
            return data;
        })
        .then(data => {
            showAlert('success', data.message || 'Link updated successfully.');
            window.setTimeout(() => location.reload(), 800);
        })
        .catch(error => {
            console.error('Update link error:', error);
            showAlert('danger', error.message || 'An error occurred while updating the link.');
            saveBtn.innerHTML = originalContent;
            saveBtn.disabled = false;
        });
}

// Initialize event handlers after the analytics overview has loaded.
document.addEventListener('DOMContentLoaded', function () {
    document.addEventListener('click', function (event) {
        const deleteBtn = event.target.closest('.delete-link-btn');
        if (deleteBtn) {
            deleteLink(deleteBtn.dataset.linkId, deleteBtn.dataset.linkCode, deleteBtn);
            return;
        }

        const toggleBtn = event.target.closest('.toggle-link-btn');
        if (toggleBtn) {
            toggleLink(toggleBtn.dataset.linkId, toggleBtn);
            return;
        }

        const editBtn = event.target.closest('.edit-link-btn');
        if (editBtn) openEditLinkModal(editBtn);
    });

    const ruleSelect = document.getElementById('editBehaviorRule');
    if (ruleSelect) {
        ruleSelect.addEventListener('change', function () {
            const progressiveFields = document.getElementById('progressiveFields');
            const passwordFields = document.getElementById('passwordFields');
            if (progressiveFields) progressiveFields.style.display = this.value === 'progression' ? 'block' : 'none';
            if (passwordFields) passwordFields.style.display = this.value === 'password_protected' ? 'block' : 'none';
        });
    }

    const saveBtn = document.getElementById('saveLinkBtn');
    if (saveBtn) saveBtn.addEventListener('click', () => saveLinkChanges(saveBtn));
});