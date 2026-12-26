<?php
declare(strict_types=1);

namespace wise\login\captcha;

use Throwable;
use wise\login\ip\CidrMatcher;
use wise\login\lock\LoginLockManager;

/**
 * 验证码展示策略（页面渲染侧）
 *
 * 为什么需要它：
 *   {@see \wise\login\action\CaptchaCheckAction} 只在**提交登录**时按失败次数判定
 *   是否要求验证码；而登录页是另一次 GET 请求，渲染时还没有用户名
 *   （失败计数键是 ip + username），无法直接算出"这次该不该显示验证码"。
 *   若不额外记录，表现就是「输错后验证码出现，一刷新又消失」。
 *
 * 做法：
 *   - 失败次数达到阈值时 {@see self::mark()} 在 Session 打标；
 *   - 登录页渲染时 {@see self::isRequired()} 读取标记；
 *   - 登录成功 {@see self::clear()} 清除标记。
 *
 * 有效性用真实计数兜底：管理员清空锁定/计数、或计数已过衰减窗口后，
 * 刷新页面验证码会自动消失，不会留下"计数已清、页面还要求验证码"的死结。
 *
 * @package wise\login\captcha
 */
final class CaptchaPolicy
{
    /**
     * Session 标记键
     */
    public const SESSION_KEY = 'wise_login_captcha_required';

    private function __construct()
    {
    }

    /**
     * 验证码功能是否开启（关闭时任何情况都不显示）
     */
    public static function enabled(): bool
    {
        return (bool) config('wise-auth.login.captcha.enabled', true);
    }

    /**
     * 失败次数阈值
     *
     * <= 0 表示每次登录都要验证码（与 CaptchaCheckAction 语义一致）
     */
    public static function threshold(): int
    {
        return (int) config('wise-auth.login.middleware.login_guard.require_captcha_after_failures', 1);
    }

    /**
     * 本次失败是否已达到"需要验证码"的程度
     *
     * @param int $attempts 累计失败次数（含本次）
     */
    public static function reached(int $attempts): bool
    {
        $threshold = self::threshold();

        return $threshold <= 0 || $attempts >= $threshold;
    }

    /**
     * 打标：该浏览器已被要求输入验证码
     *
     * 记录用户名是为了后续能用真实失败计数做二次校验（见 isRequired）。
     */
    public static function mark(?string $username): void
    {
        try {
            session(self::SESSION_KEY, [
                'username' => (string) $username,
                'at'       => time(),
            ]);
        } catch (Throwable) {
        }
    }

    /**
     * 清除标记（登录成功后调用）
     */
    public static function clear(): void
    {
        try {
            session(self::SESSION_KEY, null);
        } catch (Throwable) {
        }
    }

    /**
     * 登录页渲染时是否需要显示验证码
     */
    public static function isRequired(): bool
    {
        if (!self::enabled()) {
            return false;
        }

        if (self::threshold() <= 0) {
            return true;
        }

        $flag = self::flag();
        if ($flag === null) {
            return false;
        }

        $username = (string) ($flag['username'] ?? '');
        if ($username !== '') {
            try {
                $manager = app(LoginLockManager::class);
                $ip      = CidrMatcher::fromRequest(request());

                if ($manager->getAttempts($username, $ip) < self::threshold()) {
                    self::clear();
                    return false;
                }
            } catch (Throwable) {
            }
        }

        return true;
    }

    /**
     * 读取未过期的 Session 标记
     *
     * @return array{username:string,at:int}|null
     */
    private static function flag(): ?array
    {
        try {
            $flag = session(self::SESSION_KEY);
        } catch (Throwable) {
            return null;
        }

        if (!is_array($flag) || empty($flag['at'])) {
            return null;
        }

        $ttl = max(60, (int) config('wise-auth.login.failed_attempts.decay_minutes', 60) * 60);

        if (time() - (int) $flag['at'] > $ttl) {
            self::clear();
            return null;
        }

        return $flag;
    }
}
