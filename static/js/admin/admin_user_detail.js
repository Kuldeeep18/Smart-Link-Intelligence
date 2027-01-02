let currentUserId = null;
let currentUsername = '';
let tierModal = null;

document.addEventListener('DOMContentLoaded', function () {
    const modalElement = document.getElementById('tierSelectionModal');
    if (modalElement) {
        tierModal = new bootstrap.Modal(modalElement);
    }
});

function deleteUser(userId, username) {
    if (confirm(`Are you sure you want to delete user "${username}"? This will permanently delete all their links, visits, and ads. This action cannot be undone.`)) {
        fetch(`/admin/users/${userId}/delete`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            }
        })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    showToast(data.message, 'success');
                    setTimeout(() => { window.location.href = '/admin/users'; }, 1500);
                } else {
                    showToast('Error: ' + data.message, 'error');
                }
            })
            .catch(error => {
                showToast('Error deleting user: ' + error, 'error');
            });
    }
}

function togglePremium(userId, username, currentStatus) {
    if (currentStatus) {
        // If already premium, confirm removal
        if (confirm(`Are you sure you want to REMOVE premium access for "${username}"?`)) {
            executePremiumToggle(userId, null);
        }
    } else {
        // If not premium, show tier selection modal
        currentUserId = userId;
        currentUsername = username;
        document.getElementById('modalUsername').textContent = username;
        if (tierModal) tierModal.show();
    }
}

function confirmPremiumGrant(tier) {
    if (confirm(`Are you sure you want to grant ${tier.replace('_', ' ')} access to "${currentUsername}"?`)) {
        executePremiumToggle(currentUserId, tier);
        if (tierModal) tierModal.hide();
    }
}

function executePremiumToggle(userId, tier) {
    fetch(`/admin/users/${userId}/toggle-premium`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({ tier: tier })
    })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                showToast(data.message, 'success');
                setTimeout(() => location.reload(), 1500);
            } else {
                showToast('Error: ' + data.message, 'error');
            }
        })
        .catch(error => {
            showToast('Error toggling premium: ' + error, 'error');
        });
}

function toggleAd(adId) {
    fetch(`/admin/ads/${adId}/toggle`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        }
    })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                showToast(data.message || 'Ad status toggled successfully', 'success');
                setTimeout(() => location.reload(), 1500);
            } else {
                showToast('Error: ' + data.message, 'error');
            }
        })
        .catch(error => {
            showToast('Error toggling ad: ' + error, 'error');
        });
}

function deleteAd(adId) {
    if (confirm('Are you sure you want to delete this ad?')) {
        fetch(`/admin/ads/${adId}/delete`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            }
        })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    showToast(data.message || 'Ad deleted successfully', 'success');
                    setTimeout(() => location.reload(), 1500);
                } else {
                    showToast('Error: ' + data.message, 'error');
                }
            })
            .catch(error => {
                showToast('Error deleting ad: ' + error, 'error');
            });
    }
}

document.addEventListener('click', function (event) {
    const button = event.target.closest('[data-action]');
    if (!button) return;
    const { action, userId, username, isPremium, adId } = button.dataset;
    switch (action) {
        case 'delete-user':
            deleteUser(userId, username);
            break;
        case 'toggle-premium':
            togglePremium(userId, username, isPremium === 'true');
            break;
        case 'toggle-ad':
            toggleAd(adId);
            break;
        case 'delete-ad':
            deleteAd(adId);
            break;
    }
});
