<?php
declare(strict_types=1);

namespace wise\login\twofactor;

/**
 * 邮箱验证码 2FA 驱动
 *
 * 投递走 wise-notification 的 email 通道（PHPMailer + SMTP），验证码生命周期走
 * CodeManager；本类只负责「取邮箱 + 组装邮件」。
 *
 * 依赖：wiseadmin/wise-notification（宿主默认已安装）
 * 配置：wise-notification.channels.email（env SMTP_HOST / SMTP_USER / SMTP_PASS / MAIL_FROM）
 *      wise-auth.login.two_factor.channels.email（enabled / target_field / subject）
 */
class EmailTwoFactorDriver extends AbstractCodeDriver
{
    /** 验证码场景（CodeManager 缓存键：login_2fa_email:{email}） */
    public const SCENE = 'login_2fa_email';

    protected function channel(): string
    {
        return 'email';
    }

    protected function scene(): string
    {
        return self::SCENE;
    }

    /**
     * 邮箱大小写不敏感：统一小写，保证发送与校验的缓存键一致
     */
    protected function normalizeTarget(string $target): string
    {
        return strtolower(trim($target));
    }

    protected function missingTargetMessage(): string
    {
        return '当前账号未绑定邮箱，无法使用邮箱验证码';
    }

    protected function channelReady(): bool
    {
        if (!class_exists(\PHPMailer\PHPMailer\PHPMailer::class)) {
            return false;
        }

        $host = trim((string) config('wise-notification.channels.email.host', ''));
        $from = trim((string) config('wise-notification.channels.email.from.address', ''));

        return $host !== '' && $from !== '';
    }

    protected function buildMessage(string $code): array
    {
        $subject = trim((string) ($this->channelConfig()['subject'] ?? ''));
        if ($subject === '') {
            $subject = '登录验证码';
        }

        $minutes = max(1, (int) ceil($this->codeTtl() / 60));

        $html = '<p>您的登录验证码：<strong style="font-size:24px;letter-spacing:2px">' . $code . '</strong></p>'
            . '<p>有效期 ' . $minutes . ' 分钟，请勿泄露给他人。如非本人操作，请立即修改密码。</p>';

        $text = '您的登录验证码：' . $code . '，有效期 ' . $minutes . ' 分钟，请勿泄露给他人。';

        return [
            $subject,
            $html,
            [
                'alt_body'     => $text,
                'message_type' => 'verify_code',
            ],
        ];
    }
}
