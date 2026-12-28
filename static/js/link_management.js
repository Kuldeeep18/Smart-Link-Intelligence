document.addEventListener('DOMContentLoaded', function () {
    // Initialize form fields visibility on page load
    showHideFields();

    const form = document.getElementById('linkCreateForm');
    const resetButton = document.getElementById('resetLinkCreateBtn');

    if (form) {
        form.addEventListener('submit', function (e) {
            const behaviorRule = document.getElementById('behaviorRule');
            if (!behaviorRule) return;

            if (behaviorRule.value === 'progression') {
                const returningUrl = document.querySelector('input[name="returning_url"]');
                const ctaUrl = document.querySelector('input[name="cta_url"]');

                if (!returningUrl || !ctaUrl || !returningUrl.value.trim() || !ctaUrl.value.trim()) {
                    e.preventDefault();
                    if (typeof window.showToast === 'function') {
                        window.showToast('Please fill in both Returning URL and CTA URL for progressive redirect.', 'warning');
                    }
                    return false;
                }
            } else if (behaviorRule.value === 'password_protected') {
                const password = document.querySelector('input[name="password"]');
                if (!password || !password.value.trim()) {
                    e.preventDefault();
                    if (typeof window.showToast === 'function') {
                        window.showToast('Please enter a password for the protected link.', 'warning');
                    }
                    return false;
                }
            }
        });

        if (resetButton) {
            resetButton.addEventListener('click', function (e) {
                e.preventDefault();
                form.reset();
                form.classList.remove('was-validated');
                showHideFields();
                if (typeof window.resetLinkLivePreviews === 'function') {
                    window.resetLinkLivePreviews();
                }
            });
        }
    }
});

// Simple function to show/hide fields based on dropdown selection
function showHideFields() {
    const behaviorRule = document.getElementById('behaviorRule');
    const progressiveFields = document.getElementById('progressiveFields');
    const passwordFields = document.getElementById('passwordFields');
    if (!behaviorRule) return;

    // Hide all fields first
    if (progressiveFields) progressiveFields.style.display = 'none';
    if (passwordFields) {
        passwordFields.style.display = 'none';
    }

    // Show relevant fields
    if (behaviorRule.value === 'progression') {
        if (progressiveFields) progressiveFields.style.display = 'block';
    } else if (behaviorRule.value === 'password_protected') {
        if (passwordFields) passwordFields.style.display = 'block';
    }

    const returningUrl = document.querySelector('input[name="returning_url"]');
    const ctaUrl = document.querySelector('input[name="cta_url"]');
    const password = document.querySelector('input[name="password"]');
    const isProgression = behaviorRule.value === 'progression';
    const isPasswordProtected = behaviorRule.value === 'password_protected';

    if (returningUrl) returningUrl.required = isProgression;
    if (ctaUrl) ctaUrl.required = isProgression;
    if (password) password.required = isPasswordProtected;
}
