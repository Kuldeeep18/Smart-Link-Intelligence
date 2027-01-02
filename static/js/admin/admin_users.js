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
                    setTimeout(() => location.reload(), 1500);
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
    const action = currentStatus ? 'remove' : 'grant';
    if (confirm(`Are you sure you want to ${action} premium access for "${username}"?`)) {
        fetch(`/admin/users/${userId}/toggle-premium`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            }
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
}

document.addEventListener('click', function (event) {
    const button = event.target.closest('[data-action]');
    if (!button) return;
    const { action, userId, username, isPremium } = button.dataset;
    if (action === 'delete-user') {
        deleteUser(userId, username);
    } else if (action === 'toggle-premium') {
        togglePremium(userId, username, isPremium === 'true');
    }
});
