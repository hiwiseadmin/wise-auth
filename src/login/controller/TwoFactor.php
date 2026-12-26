<?php
declare(strict_types=1);

namespace wise\login\controller;

use think\facade\Session;
use wise\login\contract\TotpUserInterface;
use wise\login\event\EventLogger;
use wise\login\exception\BackupCodeInvalidException;
use wise\login\middleware\CsrfTokenMiddleware;
use wise\login\middleware\TwoFactorMiddleware;
use wise\login\totp\BackupCodeManager;
use wise\login\totp\TotpManager;
use wise\login\twofactor\TwoFactorService;

/**
 * 后台双因素认证挑战页与校验端点
 *
 * 由 RouteRegistrar 注册到 admin 应用：
 *   GET  /admin/auth/2fa/challenge  挑战页（TOTP / 备份码 / 邮箱 / 短信）
 *   POST /admin/auth/2fa/verify     校验验证码并标记会话已通过 2FA
 *   POST /admin/auth/2fa/send       向邮箱/短信发送验证码
 *
 * 路由不参与 TwoFactorMiddleware 拦截（由该中间件按路径放行），
 * 但仍在 RbacMiddleware 登录校验之后执行（authenticated_routes 跳过权限节点）。
 */
class TwoFactor extends \app\admin\controller\BaseController
{
    protected const VIEW_SCOPE = 'wise-auth';

    protected function initialize()
    {
        parent::initialize();

        try {
            if (defined('WISEADMIN')) {
                \app\common\view\ViewScope::activate(self::VIEW_SCOPE);
            } else {
                $this->request->view_scope = self::VIEW_SCOPE;
            }
        } catch (\Throwable $e) {
        }
    }

    /**
     * 2FA 挑战页
     */
    public function challenge()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return redirect('/admin/login');
        }

        if (!$user->isTotpEnabled() || $this->isTwoFactorVerified($user)) {
            return redirect($this->pullRedirect());
        }

        $service = app(TwoFactorService::class);
        $qr = '';
        try {
            if ($user->getTotpSecret()) {
                $qr = app(TotpManager::class)->getQrDataUri($user, 180);
            }
        } catch (\Throwable $e) {
            $qr = '';
        }

        return $this->assign([
            'csrf_token'       => CsrfTokenMiddleware::getToken($this->request),
            'channels'         => $service->channels($user),
            'default_channel'  => $service->defaultChannel($user),
            'totp_qr'          => $qr,
            'user_label'       => $user->getTotpLabel(),
            'remember_enabled' => (bool) config('wise-auth.login.device_management.remember_device_enabled', true),
        ])->fetch('admin/login_2fa/index');
    }

    /**
     * 校验验证码（TOTP / 备份码 / 邮箱 / 短信）
     */
    public function verify()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return $this->error('请先登录');
        }

        if (!$user->isTotpEnabled()) {
            return $this->success('2FA 已关闭', ['redirect' => $this->pullRedirect()]);
        }

        $service = app(TwoFactorService::class);
        $channel = strtolower(trim($this->paramString('channel')));
        $code    = trim($this->paramString('code'));

        if ($code === '') {
            return $this->error('请输入验证码');
        }

        if ($channel === '') {
            $channel = $service->defaultChannel($user);
        }

        $ok        = false;
        $backupTry = false;
        try {
            $ok = $service->verify($user, $channel, $code);
        } catch (BackupCodeInvalidException $e) {
            return $this->error($e->getMessage(), [
                'retry_after' => $e->getData()['retry_after'] ?? null,
            ]);
        } catch (\Throwable $e) {
            $ok = false;
        }

        if (!$ok
            && $channel === TwoFactorService::CHANNEL_TOTP
            && preg_match('/^[A-Z2-9]{6,12}$/i', $code) === 1
            && !ctype_digit($code)
        ) {
            $backupTry = true;
            try {
                $ok = app(BackupCodeManager::class)->consume($user, $code);
            } catch (BackupCodeInvalidException $e) {
                return $this->error($e->getMessage(), [
                    'retry_after' => $e->getData()['retry_after'] ?? null,
                ]);
            } catch (\Throwable $e) {
                $ok = false;
            }
        }

        if (!$ok) {
            $this->logEvent('totp_failed', [
                'reason'     => $backupTry ? 'invalid_backup_code' : 'invalid_code',
                'channel'    => $channel,
                'user_id'    => (int) $user->getKey(),
            ], $user);

            return $this->error('验证码错误或已过期');
        }

        TwoFactorMiddleware::markVerified($this->request);

        if ($this->paramString('remember') === '1'
            && (bool) config('wise-auth.login.device_management.remember_device_enabled', true)
        ) {
            try {
                TwoFactorMiddleware::markRemembered($this->request, (int) $user->getKey());
            } catch (\Throwable $e) {
            }
        }

        $this->logEvent('totp_verified', [
            'channel' => $channel,
            'user_id' => (int) $user->getKey(),
        ], $user);

        return $this->success('验证成功', ['redirect' => $this->pullRedirect()]);
    }

    /**
     * 发送邮箱 / 短信验证码
     */
    public function send()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return $this->error('请先登录');
        }

        if (!$user->isTotpEnabled()) {
            return $this->error('2FA 未启用');
        }

        $service = app(TwoFactorService::class);
        $channel = strtolower(trim($this->paramString('channel')));
        if ($channel === '') {
            $channel = $service->defaultChannel($user);
        }

        if ($channel === TwoFactorService::CHANNEL_TOTP) {
            return $this->error('动态验证码由验证器本地生成，无需发送');
        }

        $result = $service->send($user, $channel);
        if (!($result['success'] ?? false)) {
            return $this->error((string) ($result['error'] ?? '验证码发送失败'), [
                'retry_after' => $result['retry_after'] ?? null,
            ]);
        }

        return $this->success('验证码已发送', [
            'channel'    => $channel,
            'expires_in' => $service->codeTtl($channel),
        ]);
    }

    /**
     * 通过容器解析当前登录用户（需实现 TotpUserInterface）
     */
    protected function resolveTotpUser(): ?TotpUserInterface
    {
        try {
            if (!app()->has('wise_login_security.user_resolver')) {
                return null;
            }
            $resolver = app('wise_login_security.user_resolver');
            if (is_callable($resolver)) {
                $resolver = $resolver($this->request);
            }
        } catch (\Throwable $e) {
            return null;
        }

        return $resolver instanceof TotpUserInterface ? $resolver : null;
    }

    /**
     * 当前用户是否已通过 2FA（按用户 ID 绑定，防止同会话切换账号继承标记）
     */
    protected function isTwoFactorVerified(TotpUserInterface $user): bool
    {
        if (!(bool) Session::get('wise_login_security.totp_verified')) {
            return false;
        }

        $verifiedUid = Session::get('wise_login_security.totp_verified_uid');
        if ($verifiedUid !== null && $verifiedUid !== '' && method_exists($user, 'getKey')) {
            return (string) $user->getKey() === (string) $verifiedUid;
        }

        return true;
    }

    /**
     * 取出并清除 2FA 完成后的回跳地址（仅允许站内相对路径）
     */
    protected function pullRedirect(): string
    {
        $stored = Session::get('wise_login_security.2fa_redirect');
        Session::delete('wise_login_security.2fa_redirect');

        if (is_string($stored) && str_starts_with($stored, '/') && !str_starts_with($stored, '//')) {
            return $stored;
        }

        $fallback = trim((string) config('wise-auth.login.two_factor.success_redirect', '/admin/index'));

        return ($fallback !== '' && str_starts_with($fallback, '/') && !str_starts_with($fallback, '//'))
            ? $fallback
            : '/admin/index';
    }

    /**
     * 读取请求标量参数（非标量归一为空串）
     */
    protected function paramString(string $name): string
    {
        $value = $this->request->param($name, '');
        return is_scalar($value) ? (string) $value : '';
    }

    protected function logEvent(string $type, array $data, TotpUserInterface $user): void
    {
        try {
            app(EventLogger::class)->log($type, $data, $this->request, $user->getTotpLabel());
        } catch (\Throwable $e) {
        }
    }
}
