/**
 * RE:Verify — Admin JavaScript
 *
 * Vanilla JS only. No jQuery dependency.
 * Scoped to .rev-wrap — never touches global WP admin DOM.
 *
 * Responsibilities (Phase 3):
 *  - Copy-to-clipboard for the issued code display
 *  - Client-side form validation before submit (UX only — server validates too)
 *
 * Phase 3 — RE:Verify Plugin
 */

(function () {
    'use strict';

    // Run after DOM is ready.
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    function init() {
        initCopyButtons();
        initFormValidation();
    }

    // -------------------------------------------------------------------------
    // Copy to Clipboard
    // -------------------------------------------------------------------------

    function initCopyButtons() {
        const wrap = document.querySelector('.re-verify-wrap');
        if (!wrap) return;

        wrap.addEventListener('click', function (e) {
            const btn = e.target.closest('[data-copy-target]');
            if (!btn) return;

            const targetId = btn.getAttribute('data-copy-target');
            const source   = document.getElementById(targetId);
            if (!source) return;

            const text = source.textContent.trim();

            // Use modern Clipboard API where available; fall back to execCommand.
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(function () {
                    flashCopied(btn);
                }).catch(function () {
                    legacyCopy(text, btn);
                });
            } else {
                legacyCopy(text, btn);
            }
        });
    }

    /**
     * execCommand fallback — still works in older browsers and non-HTTPS local dev.
     */
    function legacyCopy(text, btn) {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();

        try {
            document.execCommand('copy');
            flashCopied(btn);
        } catch (err) {
            console.warn('[RE:Verify] Copy failed:', err);
        }

        document.body.removeChild(ta);
    }

    /**
     * Briefly changes the copy button label to confirm the action.
     * Reverts after 2 seconds.
     */
    function flashCopied(btn) {
        const originalHTML = btn.innerHTML;
        btn.classList.add('re-verify-copy-btn--copied');
        btn.innerHTML = `
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path d="M3 8l4 4 6-6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            Copied
        `;
        btn.setAttribute('aria-label', 'Copied to clipboard');

        setTimeout(function () {
            btn.classList.remove('re-verify-copy-btn--copied');
            btn.innerHTML = originalHTML;
            btn.setAttribute('aria-label', 'Copy code to clipboard');
        }, 2000);
    }

    // -------------------------------------------------------------------------
    // Client-side Form Validation
    // Prevents empty submits. Server still validates — this is just UX.
    // -------------------------------------------------------------------------

    function initFormValidation() {
        const form = document.querySelector('.re-verify-form');
        if (!form) return;

        form.addEventListener('submit', function (e) {
            const branch  = form.querySelector('[name="branch"]');
            const docType = form.querySelector('[name="doc_type"]');

            let valid = true;

            if (branch && !branch.value.trim()) {
                markInvalid(branch, 'Select a branch.');
                valid = false;
            } else if (branch) {
                clearInvalid(branch);
            }

            if (docType && !docType.value.trim()) {
                markInvalid(docType, 'Select a document type.');
                valid = false;
            } else if (docType) {
                clearInvalid(docType);
            }

            if (!valid) {
                e.preventDefault();
            }
        });
    }

    function markInvalid(field, message) {
        field.classList.add('re-verify-field--invalid');
        field.setAttribute('aria-invalid', 'true');

        // Avoid duplicating error messages on repeated submits.
        let msg = field.parentElement.querySelector('.re-verify-field__error');
        if (!msg) {
            msg = document.createElement('span');
            msg.className = 're-verify-field__error';
            msg.setAttribute('role', 'alert');
            field.parentElement.appendChild(msg);
        }
        msg.textContent = message;
    }

    function clearInvalid(field) {
        field.classList.remove('re-verify-field--invalid');
        field.removeAttribute('aria-invalid');

        const msg = field.parentElement.querySelector('.re-verify-field__error');
        if (msg) msg.remove();
    }

})();