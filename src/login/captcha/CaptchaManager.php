<?php
declare(strict_types=1);

namespace wise\login\captcha;

use think\App;
use think\Request;
use wise\login\exception\CaptchaRateLimitException;
use wise\support\context\ContextualLogger;
use wise\support\rate\RateLimiter;

/**
 * 验证码管理器（业务层通常使用此类）
 *
 * 提供便捷方法：
 *  - generate(): 生成验证码
 *  - verify($key, $input): 校验
 *  - checkRateLimit($ip, $sessionId): 频率限制检查（SEC-9）
 *
 * CAPTCHA 生成频率限制
 *  - 基于 IP + 会话双维度限制
 *  - 全局兜底限制
 */
class CaptchaManager
{
    public function __construct(protected App $app)
    {
    }

    /**
     * 获取当前配置的验证码驱动实例
     *
     * @return CaptchaDriverInterface
     */
    public function driver(): CaptchaDriverInterface
    {
        return $this->app->make(CaptchaDriverInterface::class);
    }

    /**
     * 生成验证码（代理到具体驱动）
     *
     * @return array {image:string, key:string, mime:string, expire:int}
     */
    public function generate(): array
    {
        return $this->driver()->generate();
    }

    /**
     * 校验用户输入的验证码（代理到具体驱动）
     *
     * @param string $key   generate() 返回的 key
     * @param string $input 用户输入
     * @return bool
     */
    public function verify(string $key, string $input): bool
    {
        return $this->driver()->verify($key, $input);
    }

    /**
     * 从请求中提取验证码 key / 输入，统一兼容 GD 与第三方行为验证码
     *
     * 返回结构：['key' => string, 'input' => string]
     * - 通用：captcha_key / captcha_code（或 X-Captcha-Key / X-Captcha-Code 头）；
     * - Geetest v4：lot_number + captcha_output + pass_token + gen_time 打包为 JSON；
     * - 腾讯云：ticket + randstr 打包为 "ticket|randstr"；
     * - hCaptcha：h-captcha-response / hcaptcha_response 作为 token。
     *
     * @param Request $request
     * @return array{key:string,input:string}
     */
    public static function extractCredentials(Request $request): array
    {
        $key = self::scalarParam($request, 'captcha_key', 'X-Captcha-Key', '');
        $input = self::scalarParam($request, 'captcha_code', 'X-Captcha-Code', '');

        if ($input !== '') {
            return ['key' => $key, 'input' => $input];
        }

        $lotNumber = self::scalarParam($request, 'lot_number', '', '');
        if ($lotNumber !== '') {
            return ['key' => '', 'input' => (string) json_encode([
                'lot_number'     => $lotNumber,
                'captcha_output' => self::scalarParam($request, 'captcha_output', '', ''),
                'pass_token'     => self::scalarParam($request, 'pass_token', '', ''),
                'gen_time'       => self::scalarParam($request, 'gen_time', '', ''),
            ], JSON_UNESCAPED_UNICODE)];
        }

        $ticket = self::scalarParam($request, 'ticket', '', '');
        if ($ticket !== '') {
            return ['key' => '', 'input' => $ticket . '|' . self::scalarParam($request, 'randstr', '', '')];
        }

        $hcaptcha = self::scalarParam($request, 'h-captcha-response', '', '');
        if ($hcaptcha === '') {
            $hcaptcha = self::scalarParam($request, 'hcaptcha_response', '', '');
        }
        if ($hcaptcha !== '') {
            return ['key' => '', 'input' => $hcaptcha];
        }

        return ['key' => $key, 'input' => ''];
    }

    /**
     * 读取请求中的标量字段（数组/对象一律视为空，避免 strict_types TypeError）
     */
    protected static function scalarParam(Request $request, string $param, string $header, string $default): string
    {
        $value = $request->param($param);
        if (is_scalar($value) && (string) $value !== '') {
            return (string) $value;
        }
        if ($header !== '') {
            $headerValue = $request->header($header);
            if (is_scalar($headerValue) && (string) $headerValue !== '') {
                return (string) $headerValue;
            }
        }

        return $default;
    }

    /**
     * 检查 CAPTCHA 生成频率限制
     *
     * 防止恶意请求耗尽服务器资源（GD 图片生成 + 缓存写入）
     *
     * 限制维度（三层）：
     *  1. 单 IP 每分钟上限（max_per_ip_minute）
     *  2. 单会话每分钟上限（max_per_session_minute）
     *  3. 全局每分钟上限（max_global_per_minute，兜底）
     *
     * @param string      $ip        客户端 IP
     * @param string|null $sessionId 会话标识（无 IP 场景降级）
     * @throws CaptchaRateLimitException 超过任一限制时抛出
     */
    public function checkRateLimit(string $ip, ?string $sessionId = null): void
    {
        $cfg = $this->rateLimitConfig();
        if (!($cfg['enabled'] ?? true)) {
            return;
        }

        $minute = (int) floor(time() / 60);
        $prefix = rtrim($cfg['cache_prefix'] ?? 'wise_login_security:captcha_rate:', ':');
        $store = $this->resolveRateStore($cfg);

        $maxGlobal = (int) ($cfg['max_global_per_minute'] ?? 0);
        if ($maxGlobal > 0) {
            $limiter = RateLimiter::perMinute($maxGlobal)
                ->via($store)
                ->withPrefix($prefix)
                ->by('global|' . $minute);

            if ($limiter->tooManyAttempts()) {
                throw new CaptchaRateLimitException('系统繁忙，请稍后再试', [
                    'limit_type'  => 'global',
                    'retry_after' => $limiter->cooldown(),
                ]);
            }
            $limiter->hit();
        }

        $maxIp = (int) ($cfg['max_per_ip_minute'] ?? 30);
        $ipHash = md5($ip);
        $limiter = RateLimiter::perMinute($maxIp)
            ->via($store)
            ->withPrefix($prefix)
            ->by('ip|' . $ipHash . '|' . $minute);

        if ($limiter->tooManyAttempts()) {
            throw new CaptchaRateLimitException('验证码请求过于频繁，请稍后再试', [
                'limit_type'  => 'ip',
                'retry_after' => $limiter->cooldown(),
            ]);
        }
        $limiter->hit();

        $maxSession = (int) ($cfg['max_per_session_minute'] ?? 10);
        $sessionHash = $sessionId ? md5($sessionId) : $ipHash;
        $limiter = RateLimiter::perMinute($maxSession)
            ->via($store)
            ->withPrefix($prefix)
            ->by('session|' . $sessionHash . '|' . $minute);

        if ($limiter->tooManyAttempts()) {
            throw new CaptchaRateLimitException('验证码请求过于频繁，请稍后再试', [
                'limit_type'  => 'session',
                'retry_after' => $limiter->cooldown(),
            ]);
        }
        $limiter->hit();
    }

    /**
     * 解析限流存储驱动
     *
     * 配置项 captcha.rate_limit.store（留空 = 跟随应用默认缓存 cache.default）。
     * 当解析结果为 redis 但其不可用时降级到应用默认缓存并记日志，
     * 避免验证码这一安全控件因 Redis 故障而整体 500。
     *
     * @param array $cfg 限流配置
     * @return string 可用的缓存驱动名
     */
    protected function resolveRateStore(array $cfg): string
    {
        $store = trim((string) ($cfg['store'] ?? 'redis'));
        if ($store === '') {
            $store = (string) $this->app->config->get('cache.default', 'file');
        }

        if ($store === 'redis') {
            try {
                $this->app->cache->store('redis')->handler();
            } catch (\Throwable $e) {
                ContextualLogger::warning(
                    '[login-security] Redis 不可用，验证码限流降级到应用默认缓存: ' . $e->getMessage()
                );
                $store = (string) $this->app->config->get('cache.default', 'file');
            }
        }

        return $store;
    }

    /**
     * 获取频率限制配置
     *
     * @return array
     */
    protected function rateLimitConfig(): array
    {
        return (array) $this->app->config->get('wise-auth.login.captcha.rate_limit', []);
    }
}
