document.addEventListener('DOMContentLoaded', function () {
    const table = document.getElementById('dashboardLinksTable');
    const selectAll = document.getElementById('selectAllLinks');
    const countEl = document.getElementById('selectedLinksCount');
    const pauseBtn = document.getElementById('bulkPauseBtn');
    const resumeBtn = document.getElementById('bulkResumeBtn');
    const exportBtn = document.getElementById('bulkExportCsvBtn');
    const deleteBtn = document.getElementById('bulkDeleteBtn');

    if (!table || !selectAll) {
        return;
    }

    function notify(message, type) {
        if (typeof window.showToast === 'function') {
            window.showToast(message, type || 'info');
        }
    }

    function getCheckboxes() {
        return Array.from(table.querySelectorAll('.link-select-checkbox'));
    }

    function getSelectedIds() {
        return getCheckboxes()
            .filter(cb => cb.checked)
            .map(cb => Number(cb.value))
            .filter(id => Number.isInteger(id) && id > 0);
    }

    function syncToolbarState() {
        const boxes = getCheckboxes();
        const selected = boxes.filter(cb => cb.checked);
        const hasSelection = selected.length > 0;

        if (countEl) {
            countEl.textContent = String(selected.length);
        }
        if (pauseBtn) pauseBtn.disabled = !hasSelection;
        if (resumeBtn) resumeBtn.disabled = !hasSelection;
        if (deleteBtn) deleteBtn.disabled = !hasSelection;

        selectAll.checked = boxes.length > 0 && selected.length === boxes.length;
        selectAll.indeterminate = selected.length > 0 && selected.length < boxes.length;
    }

    async function runBulkStatus(action) {
        const linkIds = getSelectedIds();
        if (!linkIds.length) return;

        const targetBtn = action === 'pause' ? pauseBtn : resumeBtn;
        if (targetBtn) targetBtn.disabled = true;

        try {
            const response = await fetch('/links/bulk-status', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ link_ids: linkIds, action: action }),
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok || !data.success) {
                notify(data.message || `Could not ${action} selected links.`, 'danger');
                syncToolbarState();
                return;
            }
            notify(data.message || 'Links updated.', 'success');
            setTimeout(() => window.location.reload(), 500);
        } catch {
            notify(`Request failed while trying to ${action} selected links.`, 'danger');
            syncToolbarState();
        }
    }

    async function runBulkDelete() {
        const linkIds = getSelectedIds();
        if (!linkIds.length) return;
        if (!window.confirm(`Delete ${linkIds.length} selected link(s) along with their visit and DDoS history? This action cannot be undone.`)) {
            return;
        }

        if (deleteBtn) deleteBtn.disabled = true;
        try {
            const response = await fetch('/links/bulk-delete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ link_ids: linkIds }),
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok || !data.success) {
                notify(data.message || 'Could not delete selected links.', 'danger');
                syncToolbarState();
                return;
            }
            notify(data.message || 'Selected links deleted.', 'success');
            setTimeout(() => window.location.reload(), 500);
        } catch {
            notify('Request failed while deleting selected links.', 'danger');
            syncToolbarState();
        }
    }

    selectAll.addEventListener('change', function () {
        const checked = selectAll.checked;
        getCheckboxes().forEach(cb => {
            cb.checked = checked;
        });
        syncToolbarState();
    });

    table.addEventListener('change', function (e) {
        if (e.target && e.target.classList.contains('link-select-checkbox')) {
            syncToolbarState();
        }
    });

    if (pauseBtn) {
        pauseBtn.addEventListener('click', function () {
            runBulkStatus('pause');
        });
    }

    if (resumeBtn) {
        resumeBtn.addEventListener('click', function () {
            runBulkStatus('resume');
        });
    }

    if (deleteBtn) {
        deleteBtn.addEventListener('click', function () {
            runBulkDelete();
        });
    }

    if (exportBtn) {
        exportBtn.addEventListener('click', function () {
            const selectedIds = getSelectedIds();
            const url = selectedIds.length
                ? '/links/export-csv?ids=' + encodeURIComponent(selectedIds.join(','))
                : '/links/export-csv';
            window.location.href = url;
        });
    }

    syncToolbarState();
});
