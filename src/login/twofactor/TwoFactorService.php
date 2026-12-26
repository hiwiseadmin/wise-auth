<?php
declare(strict_types=1);

namespace wise\login\twofactor;

use wise\login\contract\TotpUserInterface;
use wise\login\totp\TotpManager;

/**
 * 双因素认证编排服务
 *
 * 统一入口，供登录接口按「用户自选」的验证方式工作：
 *  - channels()：用户当前真正可用的验证方式（已启用 + 已绑定 + 通道可用）
 *  - defaultChannel()：登录页默认选中项（取用户上次选择，不可用则回退首个可用项）
 *  - send()：发送验证码（仅 email / sms）
 *  - verify()：校验验证码 / 动态码，成功即消费
 *  - remember()：记住用户本次选择，下次登录作为默认项
 *
 * TOTP 的本地校验由 TotpManager 负责，邮箱/短信由注册表内的驱动负责，
 * 本类只做「选路 + 统一返回」。
 */
class TwoFactorService
{
    public const CHANNEL_TOTP  = 'totp';
    public const CHANNEL_EMAIL = 'email';
    public const CHANNEL_SMS   = 'sms';

    /** 通道 → 展示名 */
    private const LABELS = [
        self::CHANNEL_TOTP  => '动态验证码',
        self::CHANNEL_EMAIL => '邮箱验证码',
        self::CHANNEL_SMS   => '短信验证码',
    ];

    public function __construct(
        protected TotpManager $totp,
    ) {
    }

    /**
     * 用户当前可用的验证方式
     *
     * 「2FA 已开启」由 totp_enabled 决定（账号级开关）；在此前提下，
     * 邮箱/短信还需通道可用且用户已绑定对应目标。
     *
     * @return string[]
     */
    public function availableNames(TotpUserInterface $user): array
    {
        if (!$user->isTotpEnabled()) {
            return [];
        }

        $names = [self::CHANNEL_TOTP];

        foreach (TwoFactorChannelRegistry::available() as $name => $driver) {
            if (!isset(self::LABELS[$name])) {
                continue;
            }
            if ($driver->resolveTarget($user) !== '') {
                $names[] = $name;
            }
        }

        return $names;
    }

    /**
     * 可选方式列表（供前端渲染切换项）
     *
     * @return array<int, array{name: string, label: string, default: bool}>
     */
    public function channels(TotpUserInterface $user): array
    {
        $default = $this->defaultChannel($user);
        $list    = [];

        foreach ($this->availableNames($user) as $name) {
            $list[] = [
                'name'    => $name,
                'label'   => self::LABELS[$name],
                'default' => $name === $default,
            ];
        }

        return $list;
    }

    /**
     * 登录页默认验证方式
     *
     * 优先用户上次选择；若该方式当前不可用（通道被关闭 / 目标被解绑），
     * 回退到首个可用项；全部不可用返回空串。
     */
    public function defaultChannel(TotpUserInterface $user): string
    {
        $names = $this->availableNames($user);

        $preferred = method_exists($user, 'getTwoFactorChannel')
            ? (string) $user->getTwoFactorChannel()
            : '';

        if ($preferred !== '' && in_array($preferred, $names, true)) {
            return $preferred;
        }

        return $names[0] ?? '';
    }

    public function isSupported(TotpUserInterface $user, string $channel): bool
    {
        return $channel !== '' && in_array($channel, $this->availableNames($user), true);
    }

    /**
     * 发送验证码（仅邮箱 / 短信）
     *
     * @return array{success: bool, error?: string, retry_after?: int}
     */
    public function send(TotpUserInterface $user, string $channel): array
    {
        if ($channel === self::CHANNEL_TOTP) {
            return ['success' => false, 'error' => '动态验证码由验证器本地生成，无需发送'];
        }

        if (!$this->isSupported($user, $channel)) {
            return ['success' => false, 'error' => '该验证方式不可用，请选择其他方式'];
        }

        $driver = TwoFactorChannelRegistry::get($channel);
        if ($driver === null) {
            return ['success' => false, 'error' => '该验证方式不可用，请选择其他方式'];
        }

        return $driver->sendCode($user);
    }

    /**
     * 校验验证码 / 动态码（成功即消费）
     *
     * @param string $channel 验证方式；空串时使用默认方式
     */
    public function verify(TotpUserInterface $user, string $channel, string $code): bool
    {
        if ($channel === '') {
            $channel = $this->defaultChannel($user);
        }

        if (!$this->isSupported($user, $channel)) {
            return false;
        }

        if ($channel === self::CHANNEL_TOTP) {
            return $this->totp->verify($user, $code);
        }

        $driver = TwoFactorChannelRegistry::get($channel);

        return $driver !== null && $driver->verify($user, $code);
    }

    /**
     * 记住用户本次选择，作为下次登录的默认项
     */
    public function remember(TotpUserInterface $user, string $channel): void
    {
        if (!$this->isSupported($user, $channel)) {
            return;
        }

        if (!method_exists($user, 'setTwoFactorChannel') || !method_exists($user, 'saveTotpConfig')) {
            return;
        }

        if (!$user->setTwoFactorChannel($channel)) {
            return;
        }

        $user->saveTotpConfig();
    }

    /**
     * 通道展示名
     */
    public function label(string $channel): string
    {
        return self::LABELS[$channel] ?? $channel;
    }

    /**
     * 验证码有效期（秒）；TOTP 与无验证码通道返回 0
     */
    public function codeTtl(string $channel): int
    {
        $driver = TwoFactorChannelRegistry::get($channel);

        return $driver !== null ? $driver->codeTtl() : 0;
    }
}
