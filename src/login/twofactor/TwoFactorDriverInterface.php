<?php
declare(strict_types=1);

namespace wise\login\twofactor;

use wise\login\contract\TotpUserInterface;

/**
 * 双因素认证驱动接口
 *
 * 除 TOTP（由 TotpManager 负责）外，支持 SMS / Email 等「一次性验证码」通道。
 * 每个驱动负责：判断自身是否可用 + 解析投递目标 + 发送验证码 + 校验验证码。
 *
 * 约定：
 *  - 投递目标只能来自用户资料（resolveTarget），不得由请求参数指定，
 *    否则攻击者可把验证码发到自己手机上；
 *  - 验证码的生成、缓存、频控、失败次数由 wise-notification 的 CodeManager
 *    统一管理，驱动不做第二套实现。
 */
interface TwoFactorDriverInterface
{
    /**
     * 获取驱动名称（email / sms）
     */
    public function getName(): string;

    /**
     * 通道是否可用于当前站点
     *
     * 需同时满足：配置启用、依赖已安装、通道参数（SMTP / 短信签名模板）已配置。
     * 返回 false 时不应向用户展示该通道。
     */
    public function isAvailable(): bool;

    /**
     * 解析该用户的投递目标（邮箱 / 手机号）
     *
     * @return string 空串表示用户未绑定该通道
     */
    public function resolveTarget(TotpUserInterface $user): string;

    /**
     * 发送验证码
     *
     * @param TotpUserInterface $user 目标用户（需同时实现 Notifiable 才能投递）
     * @return array{success: bool, error?: string, retry_after?: int} 发送结果
     */
    public function sendCode(TotpUserInterface $user): array;

    /**
     * 校验验证码（成功即消费）
     */
    public function verify(TotpUserInterface $user, string $code): bool;

    /**
     * 是否允许受信任设备跳过此 2FA 方式
     */
    public function skipForTrustedDevice(): bool;

    /**
     * 验证码有效期（秒）
     */
    public function codeTtl(): int;

    /**
     * 验证码长度（位数）
     */
    public function codeLength(): int;
}
