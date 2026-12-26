<?php
declare(strict_types=1);

namespace wise\login\controller;

use think\facade\Cache;
use think\facade\View;
use wise\login\contract\TotpUserInterface;
use wise\login\event\EventLogger;
use wise\login\exception\BackupCodeInvalidException;
use wise\login\middleware\CsrfTokenMiddleware;
use wise\login\middleware\TwoFactorMiddleware;
use wise\login\totp\BackupCodeManager;
use wise\login\totp\TotpManager;

/**
 * 后台双因素认证自助设置（当前登录用户绑定 / 关闭 / 重置 / 备份码）
 *
 * 由 RouteRegistrar 注册到 admin 应用：
 *   GET  /admin/auth/2fa/settings      自助设置页
 *   GET  /admin/auth/2fa/status        当前 2FA 状态
 *   POST /admin/auth/2fa/setup         生成待绑定的 TOTP 密钥与二维码（未启用时可用）
 *   POST /admin/auth/2fa/enable        校验动态码后启用 2FA 并返回备份码
 *   POST /admin/auth/2fa/disable       校验当前动态码/备份码后关闭 2FA
 *   POST /admin/auth/2fa/reset         校验当前动态码/备份码后重置密钥并返回新的绑定二维码
 *   POST /admin/auth/2fa/backup-codes  校验当前动态码/备份码后重新生成备份码
 *
 * 路径位于 /admin/auth/2fa/*，已在 AuthServiceProvider 中自动加入
 * authenticated_routes（仅跳过权限节点，仍需登录），并由 TwoFactorMiddleware 放行；
 * 所有 POST 端点由包内 CsrfTokenMiddleware（Session 令牌）保护。
 */
class TwoFactorSetup extends \app\admin\controller\BaseController
{
    protected const VIEW_SCOPE = 'wise-auth';

    /** 敏感操作（关闭/重置/备份码/启用）验证失败上限 */
    protected const PROOF_MAX_FAILURES = 10;

    /** 敏感操作验证失败计数时间窗口（秒） */
    protected const PROOF_WINDOW_SECONDS = 600;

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
     * 自助设置页
     */
    public function index()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return redirect('/admin/login');
        }

        View::assign('wsconfig', array_merge(
            (array) View::get('wsconfig'),
            ['js' => '../plugins/wise-auth/js/two_factor_settings']
        ));

        $backupManager = app(BackupCodeManager::class);

        return $this->assign([
            'csrf_token'       => CsrfTokenMiddleware::getToken($this->request),
            'user_label'       => $user->getTotpLabel(),
            'issuer'           => (string) config('wise-auth.login.two_factor.issuer', 'WiseAdmin'),
            'digits'           => app(TotpManager::class)->getDigits(),
            'enabled'          => $user->isTotpEnabled(),
            'pending'          => !$user->isTotpEnabled() && (string) $user->getTotpSecret() !== '',
            'backup_remaining' => $backupManager->remainingCount($user),
        ])->fetch('admin/login_2fa/settings');
    }

    /**
     * 当前用户 2FA 状态
     */
    public function status()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return $this->error('请先登录');
        }

        return $this->success('ok', $this->buildStatus($user));
    }

    /**
     * 生成待绑定的 TOTP 密钥与二维码（仅未开启状态可用）
     */
    public function setup()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return $this->error('请先登录');
        }

        if ($user->isTotpEnabled()) {
            return $this->error('双因素认证已开启，如需更换验证器请使用「重置密钥」');
        }

        $manager = app(TotpManager::class);
        $secret = $manager->generateSecret();

        $user->setTotpSecret($secret);
        $user->setTotpEnabled(false);
        $user->setBackupCodes([]);
        $user->setRecoveryCodes([]);

        if (!$this->persist($user)) {
            return $this->error('保存绑定信息失败，请稍后重试');
        }

        return $this->success('已生成绑定二维码，请使用验证器扫描并输入动态码完成启用', $this->buildSetupPayload($user, $manager));
    }

    /**
     * 校验动态码并启用 2FA，同时生成备份码（明文仅本次返回）
     */
    public function enable()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return $this->error('请先登录');
        }

        if ($user->isTotpEnabled()) {
            return $this->error('双因素认证已开启');
        }

        $secret = (string) $user->getTotpSecret();
        if ($secret === '') {
            return $this->error('请先生成绑定二维码');
        }

        $code = $this->paramString('code');
        if ($code === '') {
            return $this->error('请输入验证器显示的动态码');
        }

        if ($this->isProofRateLimited($user)) {
            return $this->error('验证失败次数过多，请稍后再试');
        }

        $manager = app(TotpManager::class);
        if (!$manager->verify($user, $code)) {
            $this->recordProofFailure($user);
            $this->logEvent('totp_failed', [
                'reason'  => 'invalid_code',
                'stage'   => 'enable',
                'user_id' => $this->userId($user),
            ], $user);

            return $this->error('验证码错误、已过期或已被使用');
        }
        $this->clearProofFailures($user);

        $backupManager = app(BackupCodeManager::class);
        $generated = $backupManager->generate();

        $user->setBackupCodes($generated['hashed']);
        $user->setRecoveryCodes([]);
        $user->setTotpEnabled(true);
        if (method_exists($user, 'setTwoFactorChannel')) {
            $user->setTwoFactorChannel('totp');
        }

        if (!$this->persist($user)) {
            return $this->error('保存失败，请稍后重试');
        }

        try {
            TwoFactorMiddleware::markVerified($this->request);
        } catch (\Throwable) {
        }

        $this->logEvent('totp_enabled', [
            'channel' => 'totp',
            'user_id' => $this->userId($user),
        ], $user);

        return $this->success('双因素认证已开启，请妥善保存备份码', [
            'enabled'                => true,
            'backup_codes'           => $generated['plain'],
            'backup_codes_remaining' => count($generated['hashed']),
        ]);
    }

    /**
     * 校验当前动态码/备份码后关闭 2FA 并清空密钥与备份码
     */
    public function disable()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return $this->error('请先登录');
        }

        if (!$user->isTotpEnabled()) {
            return $this->error('双因素认证未开启');
        }

        $code = $this->paramString('code');
        if ($code === '') {
            return $this->error('请输入当前动态码或备份码');
        }

        [$ok, $error] = $this->verifyCurrentCode($user, $code);
        if (!$ok) {
            $this->logEvent('totp_failed', [
                'reason'  => 'invalid_code',
                'stage'   => 'disable',
                'user_id' => $this->userId($user),
            ], $user);

            return $this->error($error);
        }

        $user->setTotpEnabled(false);
        $user->setTotpSecret(null);
        $user->setBackupCodes([]);
        $user->setRecoveryCodes([]);

        if (!$this->persist($user)) {
            return $this->error('保存失败，请稍后重试');
        }

        $this->logEvent('totp_disabled', [
            'user_id' => $this->userId($user),
        ], $user);

        return $this->success('双因素认证已关闭', [
            'enabled'                => false,
            'backup_codes_remaining' => 0,
        ]);
    }

    /**
     * 校验当前动态码/备份码后重置密钥并返回新的绑定二维码
     *
     * 重置后 2FA 处于「未启用」状态，需重新扫码并验证动态码才会再次生效。
     */
    public function reset()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return $this->error('请先登录');
        }

        if ($user->isTotpEnabled()) {
            $code = $this->paramString('code');
            if ($code === '') {
                return $this->error('请输入当前动态码或备份码');
            }

            [$ok, $error] = $this->verifyCurrentCode($user, $code);
            if (!$ok) {
                $this->logEvent('totp_failed', [
                    'reason'  => 'invalid_code',
                    'stage'   => 'reset',
                    'user_id' => $this->userId($user),
                ], $user);

                return $this->error($error);
            }
        }

        $manager = app(TotpManager::class);
        $secret = $manager->generateSecret();

        $user->setTotpEnabled(false);
        $user->setTotpSecret($secret);
        $user->setBackupCodes([]);
        $user->setRecoveryCodes([]);

        if (!$this->persist($user)) {
            return $this->error('保存失败，请稍后重试');
        }

        $this->logEvent('totp_secret_reset', [
            'user_id' => $this->userId($user),
        ], $user);

        return $this->success('密钥已重置，请使用新验证器重新扫描并完成启用', $this->buildSetupPayload($user, $manager));
    }

    /**
     * 校验当前动态码/备份码后重新生成备份码（明文仅本次返回）
     */
    public function backupCodes()
    {
        $user = $this->resolveTotpUser();
        if (!$user) {
            return $this->error('请先登录');
        }

        if (!$user->isTotpEnabled()) {
            return $this->error('双因素认证未开启，无法生成备份码');
        }

        $code = $this->paramString('code');
        if ($code === '') {
            return $this->error('请输入当前动态码或备份码');
        }

        [$ok, $error] = $this->verifyCurrentCode($user, $code);
        if (!$ok) {
            $this->logEvent('totp_failed', [
                'reason'  => 'invalid_code',
                'stage'   => 'backup_codes',
                'user_id' => $this->userId($user),
            ], $user);

            return $this->error($error);
        }

        $backupManager = app(BackupCodeManager::class);
        $generated = $backupManager->generate();

        $user->setBackupCodes($generated['hashed']);
        if (!$this->persist($user)) {
            return $this->error('保存失败，请稍后重试');
        }

        $this->logEvent('backup_codes_regenerated', [
            'user_id' => $this->userId($user),
            'count'   => count($generated['hashed']),
        ], $user);

        return $this->success('新的备份码已生成，原备份码已全部失效', [
            'backup_codes'           => $generated['plain'],
            'backup_codes_remaining' => count($generated['hashed']),
        ]);
    }

    /**
     * 当前用户 2FA 状态数据
     *
     * @return array<string,mixed>
     */
    protected function buildStatus(TotpUserInterface $user): array
    {
        $backupManager = app(BackupCodeManager::class);
        $enabled = $user->isTotpEnabled();
        $hasSecret = (string) $user->getTotpSecret() !== '';

        return [
            'enabled'                => $enabled,
            'pending'                => !$enabled && $hasSecret,
            'backup_codes_remaining' => $backupManager->remainingCount($user),
            'recovery_codes_remaining' => count($user->getRecoveryCodes()),
            'issuer'                 => (string) config('wise-auth.login.two_factor.issuer', 'WiseAdmin'),
            'label'                  => $user->getTotpLabel(),
        ];
    }

    /**
     * 绑定引导载荷（密钥 + otpauth URI + 二维码 data URI）
     *
     * @return array<string,mixed>
     */
    protected function buildSetupPayload(TotpUserInterface $user, TotpManager $manager): array
    {
        $qr = '';
        try {
            $qr = $manager->getQrDataUri($user, 220);
        } catch (\Throwable $e) {
            $qr = '';
        }

        return [
            'secret'       => (string) $user->getTotpSecret(),
            'otpauth_uri'  => $manager->getQrUri($user),
            'qr_data_uri'  => $qr,
            'issuer'       => (string) config('wise-auth.login.two_factor.issuer', 'WiseAdmin'),
            'algorithm'    => strtoupper($manager->getAlgorithm()),
            'digits'       => $manager->getDigits(),
            'period'       => $manager->getPeriod(),
        ];
    }

    /**
     * 校验当前动态码或备份码（用于关闭 / 重置 / 重置备份码）
     *
     * @return array{0: bool, 1: string}
     */
    protected function verifyCurrentCode(TotpUserInterface $user, string $code): array
    {
        if ($this->isProofRateLimited($user)) {
            return [false, '验证失败次数过多，请稍后再试'];
        }

        $code = trim($code);
        if ($code === '') {
            return [false, '请输入验证码'];
        }

        $manager = app(TotpManager::class);
        $normalized = preg_replace('/\s+/', '', $code) ?? '';
        $digits = $manager->getDigits();

        if (preg_match('/^\d{' . $digits . '}$/', $normalized) === 1) {
            if ($manager->verify($user, $normalized)) {
                $this->clearProofFailures($user);
                return [true, ''];
            }
            $this->recordProofFailure($user);
            return [false, '验证码错误、已过期或已被使用'];
        }

        try {
            $ok = app(BackupCodeManager::class)->consume($user, $code);
        } catch (BackupCodeInvalidException $e) {
            return [false, $e->getMessage()];
        } catch (\Throwable) {
            return [false, '验证码校验失败，请稍后重试'];
        }

        if ($ok) {
            $this->clearProofFailures($user);
            return [true, ''];
        }

        $this->recordProofFailure($user);
        return [false, '验证码错误、已过期或已被使用'];
    }

    protected function persist(TotpUserInterface $user): bool
    {
        if (!method_exists($user, 'saveTotpConfig')) {
            return false;
        }

        try {
            return (bool) $user->saveTotpConfig();
        } catch (\Throwable $e) {
            \wise\support\context\ContextualLogger::error('[login-security] 2FA 配置保存失败', [
                'exception' => $e::class,
                'message'   => $e->getMessage(),
            ]);
            return false;
        }
    }

    protected function proofRateLimitKey(TotpUserInterface $user): string
    {
        $type = method_exists($user, 'getTotpUserType') ? $user->getTotpUserType() : 'admin';
        $id = method_exists($user, 'getKey') ? (string) $user->getKey() : $user->getTotpLabel();

        return 'wise_login_security:2fa_proof_fail:' . $type . ':' . md5($id);
    }

    protected function isProofRateLimited(TotpUserInterface $user): bool
    {
        try {
            return (int) Cache::get($this->proofRateLimitKey($user), 0) >= self::PROOF_MAX_FAILURES;
        } catch (\Throwable) {
            return false;
        }
    }

    protected function recordProofFailure(TotpUserInterface $user): void
    {
        try {
            $key = $this->proofRateLimitKey($user);
            $count = (int) Cache::get($key, 0) + 1;
            Cache::set($key, $count, self::PROOF_WINDOW_SECONDS);
        } catch (\Throwable) {
        }
    }

    protected function clearProofFailures(TotpUserInterface $user): void
    {
        try {
            Cache::delete($this->proofRateLimitKey($user));
        } catch (\Throwable) {
        }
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

    protected function userId(TotpUserInterface $user): int
    {
        if (method_exists($user, 'getKey')) {
            return (int) $user->getKey();
        }

        return 0;
    }

    /**
     * 读取请求标量参数（非标量归一为空串）
     */
    protected function paramString(string $name): string
    {
        $value = $this->request->param($name, '');
        return is_scalar($value) ? trim((string) $value) : '';
    }

    protected function logEvent(string $type, array $data, TotpUserInterface $user): void
    {
        try {
            app(EventLogger::class)->log($type, $data, $this->request, $user->getTotpLabel());
        } catch (\Throwable $e) {
        }
    }
}
