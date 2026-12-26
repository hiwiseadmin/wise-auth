/**
 * 双因素认证自助设置（绑定 / 关闭 / 重置 / 备份码）
 *
 * 页面控制器由 wise-bootstrap 按 wsconfig.js 自动加载并调用 Controller.index()。
 * 统一使用 window.Wise.*（toast / dialog / clipboard / util.http），不内联业务脚本。
 */
const { ui, util } = window.Wise;

const URLS = {
    status: '/admin/auth/2fa/status',
    setup: '/admin/auth/2fa/setup',
    enable: '/admin/auth/2fa/enable',
    disable: '/admin/auth/2fa/disable',
    reset: '/admin/auth/2fa/reset',
    backupCodes: '/admin/auth/2fa/backup-codes',
};

function resetField(input) {
    if (!input) return;
    input.value = '';
    input.classList.remove('is-invalid', 'is-valid');
    const feedback = input.parentElement ? input.parentElement.querySelector('.invalid-feedback') : null;
    if (feedback) {
        const text = feedback.querySelector('.validation-text');
        if (text) text.textContent = '';
    }
}

export default {
    index() {
        const root = document.getElementById('ws-2fa-settings');
        if (!root) return;

        const csrf = root.dataset.csrf || '';
        const digits = parseInt(root.dataset.digits || '6', 10) || 6;

        const state = {
            enabled: root.dataset.enabled === '1',
            pending: root.dataset.pending === '1',
            backupRemaining: parseInt(root.dataset.backupRemaining || '0', 10) || 0,
            lastBackupCodes: [],
        };

        const els = {
            badge: document.getElementById('status-badge'),
            panelDisabled: document.getElementById('panel-disabled'),
            panelSetup: document.getElementById('panel-setup'),
            panelEnabled: document.getElementById('panel-enabled'),
            pendingHint: document.getElementById('pending-hint'),
            btnStart: document.getElementById('btn-start'),
            btnStartText: document.getElementById('btn-start-text'),
            qrImage: document.getElementById('qr-image'),
            secretText: document.getElementById('secret-text'),
            btnCopySecret: document.getElementById('btn-copy-secret'),
            enableForm: document.getElementById('enable-form'),
            enableCode: document.getElementById('enable-code'),
            btnEnable: document.getElementById('btn-enable'),
            btnCancelSetup: document.getElementById('btn-cancel-setup'),
            backupCount: document.getElementById('backup-count'),
            btnBackupCodes: document.getElementById('btn-backup-codes'),
            btnShowBackups: document.getElementById('btn-show-backups'),
            btnReset: document.getElementById('btn-reset'),
            btnDisable: document.getElementById('btn-disable'),
            proofModalEl: document.getElementById('proof-modal'),
            proofModalTitle: document.getElementById('proof-modal-title'),
            proofModalDesc: document.getElementById('proof-modal-desc'),
            proofForm: document.getElementById('proof-form'),
            proofCode: document.getElementById('proof-code'),
            proofSubmit: document.getElementById('proof-submit'),
            backupModalEl: document.getElementById('backup-modal'),
            backupModalTitle: document.getElementById('backup-modal-title'),
            backupList: document.getElementById('backup-list'),
            btnCopyBackups: document.getElementById('btn-copy-backups'),
        };

        let enableValidator = null;
        let proofValidator = null;
        if (typeof window.WsFormValidator === 'function') {
            try {
                enableValidator = new window.WsFormValidator('enable-form', { liveValidation: true, showIcons: true });
                proofValidator = new window.WsFormValidator('proof-form', { liveValidation: true, showIcons: true });
            } catch (e) {
                enableValidator = null;
                proofValidator = null;
            }
        }

        function getModal(el) {
            if (!window.bootstrap || !el || !window.bootstrap.Modal) return null;
            try {
                return typeof window.bootstrap.Modal.getOrCreateInstance === 'function'
                    ? window.bootstrap.Modal.getOrCreateInstance(el)
                    : new window.bootstrap.Modal(el);
            } catch (e) {
                return null;
            }
        }

        const proofModal = getModal(els.proofModalEl);
        const backupModal = getModal(els.backupModalEl);

        let pendingAction = null;

        async function post(url, payload) {
            return util.http.post(url, payload || {}, {
                csrf: false,
                headers: {
                    'Accept': 'application/json',
                    'X-CSRF-Token': csrf,
                },
            });
        }

        async function withBusy(button, fn) {
            if (button) {
                button.disabled = true;
                button.classList.add('disabled');
            }
            try {
                return await fn();
            } catch (e) {
                // 业务错误已由 Wise.util.http 全局错误处理 toast 展示
                return null;
            } finally {
                if (button) {
                    button.disabled = false;
                    button.classList.remove('disabled');
                }
            }
        }

        function formIsValid(form, validator) {
            if (validator && typeof validator.validateForm === 'function') {
                return validator.validateForm() === true;
            }
            const input = form ? form.querySelector('input[data-validation]') : null;
            if (!input) return true;
            const value = (input.value || '').trim();
            const min = 6;
            if (value.length < min || value.length > 16) {
                input.classList.add('is-invalid');
                const feedback = input.parentElement
                    ? input.parentElement.querySelector('.validation-text')
                    : null;
                if (feedback) feedback.textContent = '请输入有效的验证码';
                return false;
            }
            input.classList.remove('is-invalid');
            return true;
        }

        function showPanel(name) {
            if (els.panelDisabled) els.panelDisabled.classList.toggle('d-none', name !== 'disabled');
            if (els.panelSetup) els.panelSetup.classList.toggle('d-none', name !== 'setup');
            if (els.panelEnabled) els.panelEnabled.classList.toggle('d-none', name !== 'enabled');
        }

        function updateBadge() {
            if (!els.badge) return;
            els.badge.textContent = state.enabled ? '已开启' : '未开启';
            els.badge.className = 'badge px-3 py-2 ' + (state.enabled ? 'bg-success' : 'bg-secondary');
        }

        function updateBackupCount() {
            if (els.backupCount) els.backupCount.textContent = String(state.backupRemaining);
            if (els.pendingHint) els.pendingHint.classList.toggle('d-none', state.enabled || !state.pending);
            if (els.btnStartText) {
                els.btnStartText.textContent = state.pending ? '重新生成绑定二维码' : '开启双因素认证';
            }
            if (els.btnShowBackups) {
                els.btnShowBackups.classList.toggle('d-none', state.lastBackupCodes.length === 0);
            }
        }

        function showBackupCodes(codes, title) {
            const list = Array.isArray(codes) ? codes : [];
            state.lastBackupCodes = list.slice();

            if (els.backupModalTitle) els.backupModalTitle.textContent = title || '备份码';
            if (els.backupList) {
                els.backupList.innerHTML = '';
                list.forEach((code) => {
                    const col = document.createElement('div');
                    col.className = 'col';
                    const item = document.createElement('div');
                    item.className = 'border rounded-2 px-3 py-2 text-center font-monospace bg-body-tertiary';
                    item.textContent = code;
                    col.appendChild(item);
                    els.backupList.appendChild(col);
                });
            }
            if (els.btnShowBackups) {
                els.btnShowBackups.classList.toggle('d-none', list.length === 0);
            }
            if (backupModal) {
                backupModal.show();
            }
        }

        function showSetup(payload) {
            const data = payload || {};
            state.enabled = false;
            state.pending = true;

            if (els.qrImage) {
                if (data.qr_data_uri) {
                    els.qrImage.src = data.qr_data_uri;
                    els.qrImage.style.display = 'block';
                } else {
                    els.qrImage.removeAttribute('src');
                    els.qrImage.style.display = 'none';
                }
            }
            if (els.secretText) els.secretText.value = data.secret || '';
            resetField(els.enableCode);

            updateBadge();
            updateBackupCount();
            showPanel('setup');
        }

        function askProof(action) {
            pendingAction = action || null;
            if (els.proofModalTitle) els.proofModalTitle.textContent = (action && action.title) || '安全验证';
            if (els.proofModalDesc) els.proofModalDesc.textContent = (action && action.desc) || '';
            resetField(els.proofCode);
            if (proofModal) {
                proofModal.show();
            }
        }

        function updateStateFromEnabled(remaining) {
            state.enabled = true;
            state.pending = false;
            if (typeof remaining === 'number') state.backupRemaining = remaining;
            updateBadge();
            updateBackupCount();
            showPanel('enabled');
        }

        function updateStateFromDisabled() {
            state.enabled = false;
            state.pending = false;
            state.backupRemaining = 0;
            state.lastBackupCodes = [];
            updateBadge();
            updateBackupCount();
            showPanel('disabled');
        }

        // ── 事件绑定 ──

        if (els.btnStart) {
            els.btnStart.addEventListener('click', async () => {
                const res = await withBusy(els.btnStart, () => post(URLS.setup));
                if (!res) return;
                showSetup(res);
                ui.toast.success('已生成绑定二维码，请使用验证器扫码');
            });
        }

        if (els.btnCopySecret) {
            els.btnCopySecret.addEventListener('click', async () => {
                const secret = els.secretText ? els.secretText.value : '';
                if (!secret) return;
                const ok = await ui.clipboard.copy(secret);
                ui.toast[ok ? 'success' : 'error'](ok ? '密钥已复制' : '复制失败，请手动复制');
            });
        }

        if (els.enableForm) {
            els.enableForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                if (!formIsValid(els.enableForm, enableValidator)) return;
                const code = (els.enableCode ? els.enableCode.value : '').trim();
                if (!code) return;

                const res = await withBusy(els.btnEnable, () => post(URLS.enable, { code }));
                if (!res) return;

                updateStateFromEnabled(typeof res.backup_codes_remaining === 'number'
                    ? res.backup_codes_remaining
                    : state.backupRemaining);
                resetField(els.enableCode);
                showBackupCodes(res.backup_codes || [], '双因素认证已开启 · 请保存备份码');
                ui.toast.success('双因素认证已开启');
            });
        }

        if (els.btnCancelSetup) {
            els.btnCancelSetup.addEventListener('click', () => {
                resetField(els.enableCode);
                state.enabled = false;
                state.pending = true;
                updateBadge();
                updateBackupCount();
                showPanel('disabled');
            });
        }

        if (els.btnBackupCodes) {
            els.btnBackupCodes.addEventListener('click', () => {
                askProof({
                    title: '重新生成备份码',
                    desc: '需要验证当前动态码或备份码。重新生成后，原有备份码将全部失效。',
                    url: URLS.backupCodes,
                    onSuccess(res) {
                        state.backupRemaining = typeof res.backup_codes_remaining === 'number'
                            ? res.backup_codes_remaining
                            : (Array.isArray(res.backup_codes) ? res.backup_codes.length : state.backupRemaining);
                        updateBackupCount();
                        showBackupCodes(res.backup_codes || [], '新的备份码（仅显示一次）');
                        ui.toast.success('备份码已重新生成');
                    },
                });
            });
        }

        if (els.btnShowBackups) {
            els.btnShowBackups.addEventListener('click', () => {
                if (state.lastBackupCodes.length === 0) return;
                showBackupCodes(state.lastBackupCodes, '本次生成的备份码');
            });
        }

        if (els.btnReset) {
            els.btnReset.addEventListener('click', () => {
                askProof({
                    title: '重置密钥 / 更换验证器',
                    desc: '验证通过后将清除现有 2FA 配置并生成新的绑定二维码；在新验证器完成验证前，双因素认证处于关闭状态。',
                    url: URLS.reset,
                    onSuccess(res) {
                        state.backupRemaining = 0;
                        state.lastBackupCodes = [];
                        showSetup(res);
                        ui.toast.success('密钥已重置，请使用新验证器重新绑定');
                    },
                });
            });
        }

        if (els.btnDisable) {
            els.btnDisable.addEventListener('click', () => {
                askProof({
                    title: '关闭双因素认证',
                    desc: '验证通过后将关闭账号的双因素认证，并清除密钥、备份码等全部 2FA 配置。',
                    url: URLS.disable,
                    onSuccess() {
                        updateStateFromDisabled();
                        ui.toast.success('双因素认证已关闭');
                    },
                });
            });
        }

        if (els.proofForm) {
            els.proofForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                if (!formIsValid(els.proofForm, proofValidator)) return;

                const action = pendingAction;
                if (!action) return;
                const code = (els.proofCode ? els.proofCode.value : '').trim();
                if (!code) return;

                const res = await withBusy(els.proofSubmit, () => post(action.url, { code }));
                if (!res) return;

                pendingAction = null;
                resetField(els.proofCode);
                if (proofModal) proofModal.hide();
                if (typeof action.onSuccess === 'function') {
                    action.onSuccess(res);
                }
            });
        }

        if (els.proofModalEl) {
            els.proofModalEl.addEventListener('shown.bs.modal', () => {
                if (els.proofCode) els.proofCode.focus();
            });
            els.proofModalEl.addEventListener('hidden.bs.modal', () => {
                pendingAction = null;
                resetField(els.proofCode);
            });
        }

        if (els.btnCopyBackups) {
            els.btnCopyBackups.addEventListener('click', async () => {
                if (state.lastBackupCodes.length === 0) return;
                const ok = await ui.clipboard.copy(state.lastBackupCodes.join('\n'));
                ui.toast[ok ? 'success' : 'error'](ok ? '备份码已复制' : '复制失败，请手动选择复制');
            });
        }

        // ── 初始渲染 ──
        updateBadge();
        updateBackupCount();
        if (state.enabled) {
            showPanel('enabled');
        } else {
            showPanel('disabled');
        }

        if (els.enableCode && digits !== 6) {
            els.enableCode.placeholder = '请输入 ' + digits + ' 位数字动态码';
        }
    },
};
