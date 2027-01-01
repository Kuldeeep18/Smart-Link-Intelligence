function exportToExcel() {
    const exportBtn = document.getElementById('exportExcelBtn');
    const originalText = exportBtn.innerHTML;

    // Show loading state
    exportBtn.innerHTML = '<i class="bi bi-hourglass-split me-2"></i>Generating Excel...';
    exportBtn.disabled = true;

    // Trigger Excel download preserving active overview query filters
    const params = new URLSearchParams(window.location.search);
    const exportParams = new URLSearchParams();

    for (const key of ['q', 'state', 'behavior_rule']) {
        const value = params.get(key);
        if (value) {
            exportParams.set(key, value);
        }
    }

    const qs = exportParams.toString();
    window.location.href = qs
        ? `/analytics-overview/export-excel?${qs}`
        : '/analytics-overview/export-excel';

    // Reset button after a short delay
    setTimeout(() => {
        exportBtn.innerHTML = originalText;
        exportBtn.disabled = false;
    }, 2000);
}


function deleteLink(linkId, linkCode, deleteBtn) {
    // Show confirmation dialog
    if (!confirm(`Are you sure you want to delete the link "${linkCode}"?\n\nThis action cannot be undone and will delete:\n• The smart link\n• All analytics data\n• All visitor history\n\nClick OK to confirm deletion.`)) {
        return;
    }

    // Show loading state
    const originalContent = deleteBtn.innerHTML;
    deleteBtn.innerHTML = '<i class="bi bi-hourglass-split"></i>';
    deleteBtn.disabled = true;

    // Send delete request
    fetch(`/delete-link/${linkId}`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        }
    })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                showAlert('success', data.message);

                // Remove the row from table with animation
                const row = deleteBtn.closest('tr');
                row.style.transition = 'opacity 0.3s ease';
                row.style.opacity = '0';

                setTimeout(() => {
                    row.remove();

                    // Update serial numbers
                    updateSerialNumbers();

                    // Check if table is empty and show empty state
                    const tbody = document.querySelector('tbody');
                    if (tbody.children.length === 0) {
                        location.reload();
                    }
                }, 300);

            } else {
                showAlert('danger', data.message);

                // Reset button
                deleteBtn.innerHTML = originalContent;
                deleteBtn.disabled = false;
            }
        })
        .catch(error => {
            console.error('Error:', error);
            showAlert('danger', 'An error occurred while deleting the link. Please try again.');

            // Reset button
            deleteBtn.innerHTML = originalContent;
            deleteBtn.disabled = false;
        });
}


function updateSerialNumbers() {
    const rows = document.querySelectorAll('tbody tr');

    rows.forEach((row, index) => {
        const serialCell = row.querySelector('td:first-child span');

        if (serialCell) {
            serialCell.textContent = index + 1;
        }
    });
}


function showAlert(type, message) {
    if (typeof window.showToast === 'function') {
        window.showToast(message, type);
        return;
    }

    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type} alert-dismissible fade show position-fixed`;
    alertDiv.style.cssText = 'top: 20px; right: 20px; z-index: 9999; min-width: 300px;';

    const textNode = document.createTextNode(String(message ?? ''));
    const closeBtn = document.createElement('button');

    closeBtn.type = 'button';
    closeBtn.className = 'btn-close';
    closeBtn.setAttribute('data-bs-dismiss', 'alert');

    alertDiv.appendChild(textNode);
    alertDiv.appendChild(closeBtn);
    document.body.appendChild(alertDiv);

    setTimeout(() => {
        if (alertDiv.parentNode) {
            alertDiv.remove();
        }
    }, 5000);
}


// Initialize when page loads
document.addEventListener('DOMContentLoaded', function () {

    // Add event listeners for delete and edit buttons
    document.addEventListener('click', function (e) {

        if (e.target.closest('.delete-link-btn')) {
            const deleteBtn = e.target.closest('.delete-link-btn');
            const linkId = deleteBtn.dataset.linkId;
            const linkCode = deleteBtn.dataset.linkCode;

            deleteLink(linkId, linkCode, deleteBtn);
        }

        // Edit Link Modal
        if (e.target.closest('.edit-link-btn')) {
            const editBtn = e.target.closest('.edit-link-btn');

            const linkId = editBtn.dataset.linkId;
            const linkCode = editBtn.dataset.linkCode;
            const primaryUrl = editBtn.dataset.primaryUrl;
            const returningUrl = editBtn.dataset.returningUrl;
            const ctaUrl = editBtn.dataset.ctaUrl;
            const behaviorRule = editBtn.dataset.behaviorRule;

            // Populate extended edit fields
            const setValue = (id, value) => {
                const el = document.getElementById(id);
                if (el) {
                    el.value = value || '';
                }
            };

            setValue('editPreviewTitle', editBtn.dataset.previewTitle);
            setValue('editPreviewDescription', editBtn.dataset.previewDescription);
            setValue('editPreviewImage', editBtn.dataset.previewImage);
            setValue('editBehaviorRuleId', editBtn.dataset.behaviorRuleId);
            setValue('editMaxClicks', editBtn.dataset.maxClicks);
            setValue('editSecurityProfileId', '');
            setValue('editExpiresAt', toDateTimeLocalValue(editBtn.dataset.expiresAt));
            const expiryInput = document.getElementById('editExpiresAt');
            expiryInput.dataset.original = expiryInput.value;

            // Populate modal
            document.getElementById('editLinkId').value = linkId;
            document.getElementById('modalLinkCode').textContent = linkCode;
            document.getElementById('editPrimaryUrl').value = primaryUrl;
            document.getElementById('editReturningUrl').value = returningUrl;
            document.getElementById('editCtaUrl').value = ctaUrl;

            // Set behavior rule
            const ruleSelect = document.getElementById('editBehaviorRule');

            if (ruleSelect) {
                ruleSelect.value = behaviorRule;
                ruleSelect.dispatchEvent(new Event('change'));
            }

            // Show modal
           const modalElement = document.getElementById('editLinkModal');

            const editModal = new bootstrap.Modal(modalElement);

// Reset password whenever the modal opens
            setValue('editPassword', '');

            editModal.show();
        }
    });

// Reset password when modal closes
const editLinkModalElement = document.getElementById('editLinkModal');

if (editLinkModalElement) {
    editLinkModalElement.addEventListener('hidden.bs.modal', function () {
        const passwordInput = document.getElementById('editPassword');

        if (passwordInput) {
            passwordInput.value = '';
        }
    });
}
    // Handle Behavior Rule Change
    const ruleSelect = document.getElementById('editBehaviorRule');

    if (ruleSelect) {
        ruleSelect.addEventListener('change', function () {
            const rule = this.value;
            const progressiveFields = document.getElementById('progressiveFields');
            const passwordFields = document.getElementById('passwordFields');

            // Hide all fields first
            if (progressiveFields) {
                progressiveFields.style.display = 'none';
            }

            if (passwordFields) {
                passwordFields.style.display = 'none';
            }

            // Show fields relevant to selected rule
            if (rule === 'progression' && progressiveFields) {
                progressiveFields.style.display = 'block';
            } else if (rule === 'password_protected' && passwordFields) {
                passwordFields.style.display = 'block';
            }
        });
    }


    // Handle Save button click
    const saveBtn = document.getElementById('saveLinkBtn');

    if (saveBtn) {
        saveBtn.addEventListener('click', function () {

            const linkId = document.getElementById('editLinkId').value;
            const primaryUrl = document.getElementById('editPrimaryUrl').value;
            const returningUrl = document.getElementById('editReturningUrl').value;
            const ctaUrl = document.getElementById('editCtaUrl').value;

            if (!primaryUrl) {
                showAlert('danger', 'Primary URL is required');
                return;
            }

            const behaviorRule = document.getElementById('editBehaviorRule').value;
            const password = document.getElementById('editPassword').value;

            // Validate progressive fields
            if (behaviorRule === 'progression') {
                if (!returningUrl || !ctaUrl) {
                    showAlert(
                        'danger',
                        'Returning URL and CTA URL are required for Progressive Redirect'
                    );
                    return;
                }
            }

            // Validate Max Clicks before changing the button state
            const maxClicks = document.getElementById('editMaxClicks');
            let maxClicksValue = '';

            if (maxClicks) {
                maxClicksValue = maxClicks.value.trim();

                if (
                    maxClicksValue !== '' &&
                    (!/^[0-9]+$/.test(maxClicksValue) || Number(maxClicksValue) < 1)
                ) {
                    showAlert('danger', 'Max Clicks must be a positive integer.');
                    return;
                }
            }

            // Show loading state
            const originalContent = saveBtn.innerHTML;
            saveBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving...';
            saveBtn.disabled = true;

            const payload = {
                id: linkId,
                primary_url: primaryUrl,
                returning_url: returningUrl,
                cta_url: ctaUrl,
                behavior_rule: behaviorRule,
                password: password,
                max_clicks: maxClicksValue
            };

            // Extended editable settings
            const previewTitle = document.getElementById('editPreviewTitle');
            const previewDescription = document.getElementById('editPreviewDescription');
            const previewImage = document.getElementById('editPreviewImage');
            const behaviorRuleId = document.getElementById('editBehaviorRuleId');
            const securityProfileId = document.getElementById('editSecurityProfileId');
            const expiresAt = document.getElementById('editExpiresAt');

            if (previewTitle) {
                payload.preview_title = previewTitle.value;
            }

            if (previewDescription) {
                payload.preview_description = previewDescription.value;
            }

            if (previewImage) {
                payload.preview_image = previewImage.value.trim();
            }

            if (behaviorRuleId) {
                payload.behavior_rule_id = behaviorRuleId.value;
            }

            // Empty security profile selection means "keep current".
            if (securityProfileId && securityProfileId.value) {
                payload.security_profile_id =
                    securityProfileId.value === 'none' ? '' : securityProfileId.value;
            }

            if (expiresAt && expiresAt.value !== expiresAt.dataset.original) {
                payload.expires_at = expiresAt.value;
            }

            // Send update request
            fetch('/update-link', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(payload)
            })
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        showAlert('success', data.message);

                        // Reload to show updated data
                        setTimeout(() => location.reload(), 1000);
                    } else {
                        showAlert('danger', data.message);
                        saveBtn.innerHTML = originalContent;
                        saveBtn.disabled = false;
                    }
                })
                .catch(error => {
                    console.error('Error:', error);
                    showAlert('danger', 'An error occurred while updating the link');
                    saveBtn.innerHTML = originalContent;
                    saveBtn.disabled = false;
                });
        });
    }
});


// Convert a stored ISO expiry (naive UTC) into a datetime-local input value.
function toDateTimeLocalValue(iso) {
    if (!iso) {
        return '';
    }

    const match = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})/.exec(iso);

    if (!match) {
        return '';
    }

    return match[1] + 'T' + match[2];
}


// Pause / resume buttons
document.addEventListener('click', function (e) {
    const btn = e.target.closest('.toggle-pause-btn');

    if (!btn) {
        return;
    }

    e.preventDefault();

    const linkId = btn.dataset.linkId;
    const wasPaused = btn.dataset.paused === '1';
    const originalHtml = btn.innerHTML;

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm" aria-hidden="true"></span>';

    fetch('/toggle-link/' + encodeURIComponent(linkId), {
        method: 'POST',
        headers: {
            'X-Requested-With': 'XMLHttpRequest'
        }
    })
        .then(response => response.json().then(data => ({ ok: response.ok, data })))
        .then(({ data }) => {
            if (data.success) {
                showAlert('success', data.message);
                setTimeout(() => location.reload(), 800);
            } else {
                showAlert(
                    'danger',
                    data.message || (wasPaused ? 'Could not resume link' : 'Could not pause link')
                );

                btn.innerHTML = originalHtml;
                btn.disabled = false;
            }
        })
        .catch(error => {
            console.error('Error:', error);
            showAlert('danger', 'An error occurred while updating the link status');

            btn.innerHTML = originalHtml;
            btn.disabled = false;
        });
});


// Destination link health check buttons
document.addEventListener('click', function (e) {
    const btn = e.target.closest('.check-health-btn');

    if (!btn) {
        return;
    }

    e.preventDefault();

    const linkId = btn.dataset.linkId;
    const originalHtml = btn.innerHTML;

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm" aria-hidden="true"></span>';

    fetch('/links/' + encodeURIComponent(linkId) + '/check-health', {
        method: 'POST',
        headers: {
            'X-Requested-With': 'XMLHttpRequest'
        }
    })
        .then(response => response.json().then(data => ({ ok: response.ok, data })))
        .then(({ ok, data }) => {
            if (ok && data.success) {
                const badge = document.querySelector('[data-link-health-badge="' + linkId + '"]');
                if (badge) {
                    const status = data.health_status;
                    const httpCode = data.last_http_status;
                    badge.className = 'badge link-health-badge ';
                    if (status === 'healthy') {
                        badge.className += 'bg-success';
                        badge.textContent = httpCode ? 'Healthy (' + httpCode + ')' : 'Healthy';
                    } else if (status === 'broken') {
                        badge.className += 'bg-danger';
                        badge.textContent = httpCode ? 'Broken (' + httpCode + ')' : 'Broken';
                    } else {
                        badge.className += 'bg-warning text-dark';
                        badge.textContent = 'Unreachable';
                    }
                    if (data.last_health_check_at) {
                        badge.title = 'Last checked: ' + data.last_health_check_at + (httpCode ? ' (HTTP ' + httpCode + ')' : '');
                    }
                }
                const level = data.health_status === 'healthy' ? 'success' : (data.health_status === 'broken' ? 'danger' : 'warning');
                showAlert(level, data.message || 'Health check completed');
            } else {
                showAlert('danger', data.message || 'Could not check link health');
            }
        })
        .catch(error => {
            console.error('Error:', error);
            showAlert('danger', 'An error occurred while checking link health');
        })
        .finally(() => {
            btn.innerHTML = originalHtml;
            btn.disabled = false;
        });
});
