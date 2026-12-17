(function () {
    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute('content') : '';
    }

    function injectFormTokens() {
        const token = getCsrfToken();
        if (!token) return;
        document.querySelectorAll('form').forEach(function (form) {
            const method = (form.getAttribute('method') || 'GET').toUpperCase();
            if (method !== 'POST') return;
            if (!form.querySelector('input[name="csrf_token"]')) {
                const input = document.createElement('input');
                input.type = 'hidden';
                input.name = 'csrf_token';
                input.value = token;
                form.appendChild(input);
            }
        });
    }

    document.addEventListener('DOMContentLoaded', injectFormTokens);
    document.addEventListener('submit', function (event) {
        const form = event.target;
        if (!form || !form.tagName || form.tagName.toUpperCase() !== 'FORM') return;
        const method = (form.getAttribute('method') || 'GET').toUpperCase();
        if (method !== 'POST') return;
        const token = getCsrfToken();
        if (!token) return;
        let input = form.querySelector('input[name="csrf_token"]');
        if (!input) {
            input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'csrf_token';
            form.appendChild(input);
        }
        input.value = token;
    }, true);

    if (typeof window.fetch === 'function') {
        const origFetch = window.fetch;
        window.fetch = function (resource, init) {
            const opts = Object.assign({}, init || {});
            const method = (opts.method || 'GET').toUpperCase();
            if (method !== 'GET' && method !== 'HEAD') {
                const token = getCsrfToken();
                if (token) {
                    if (opts.headers instanceof Headers) {
                        if (!opts.headers.has('X-CSRFToken')) {
                            opts.headers.set('X-CSRFToken', token);
                        }
                    } else {
                        opts.headers = Object.assign({}, opts.headers || {});
                        if (!opts.headers['X-CSRFToken'] && !opts.headers['X-CSRF-Token']) {
                            opts.headers['X-CSRFToken'] = token;
                        }
                    }
                }
            }
            return origFetch.call(this, resource, opts);
        };
    }
})();
