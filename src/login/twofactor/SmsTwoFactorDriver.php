<?php
declare(strict_types=1);

namespace wise\login\twofactor;

/**
 * 短信验证码 2FA 驱动
 *
 * 投递走 wise-notification 的 sms 通道（阿里云 / 腾讯云连接器），验证码生命周期
 * 走 CodeManager；本类只负责「取手机号 + 组装模板参数」。
 *
 * 依赖：wiseadmin/wise-notification + alibabacloud/dysmsapi（或 tencentcloud/sms）
 * 配置：wise-notification.channels.sms（provider / sign_name / template_map）
 *      wise-auth.login.two_factor.channels.sms（enabled / target_field / template_code）
 *
 * 模板参数只包含 {code}：type / template_code 属通道元数据，SmsChannel 会在
 * 提交给服务商前剔除（见 SmsChannel::templateParams）。
 */
class SmsTwoFactorDriver extends AbstractCodeDriver
{
    /** 验证码场景（CodeManager 缓存键：login_2fa_sms:{phone}） */
    public const SCENE = 'login_2fa_sms';

    /** 短信模板在 template_map 中的键 */
    public const TEMPLATE_KEY = 'login_verify_code';

    protected function channel(): string
    {
        return 'sms';
    }

    protected function scene(): string
    {
        return self::SCENE;
    }

    /**
     * 归一化手机号：去分隔符，无国际区号时补 +86
     *
     * 发送与校验必须使用同一规则，否则 CodeManager 的缓存键（含 target）对不上。
     */
    protected function normalizeTarget(string $target): string
    {
        $phone = (string) preg_replace('/[\s\-\(\)]/', '', trim($target));

        if ($phone === '') {
            return '';
        }

        if (!str_starts_with($phone, '+') && !str_starts_with($phone, '0')) {
            $phone = '+86' . $phone;
        }

        return $phone;
    }

    protected function missingTargetMessage(): string
    {
        return '当前账号未绑定手机号，无法使用短信验证码';
    }

    protected function channelReady(): bool
    {
        $provider = $this->provider();
        if ($provider === '') {
            return false;
        }

        $sdkClass = match ($provider) {
            'aliyun'  => \AlibabaCloud\SDK\Dysmsapi\V20170525\Dysmsapi::class,
            'tencent' => \TencentCloud\Sms\V20210111\SmsClient::class,
            default   => null,
        };

        if ($sdkClass === null || !class_exists($sdkClass)) {
            return false;
        }

        if (trim((string) config("wise-notification.channels.sms.{$provider}.sign_name", '')) === '') {
            return false;
        }

        return $this->resolveTemplateCode($provider) !== '';
    }

    protected function buildMessage(string $code): array
    {
        $provider = $this->provider();
        $template = $this->resolveTemplateCode($provider);

        $data = [
            'type'         => self::TEMPLATE_KEY,
            'message_type' => 'verify_code',
            'code'         => $code,
        ];

        if ($template !== '') {
            $data['template_code'] = $template;
        }

        return ['登录验证码', '登录验证码：' . $code, $data];
    }

    /**
     * 解析短信服务商（仅支持 wise-notification 已实现的 aliyun / tencent）
     */
    protected function provider(): string
    {
        $provider = strtolower(trim((string) config('wise-notification.channels.sms.provider', 'aliyun')));

        return in_array($provider, ['aliyun', 'tencent'], true) ? $provider : '';
    }

    /**
     * 解析验证码模板 Code：本包显式配置优先，其次 notification 的 template_map
     */
    protected function resolveTemplateCode(string $provider): string
    {
        $template = trim((string) ($this->channelConfig()['template_code'] ?? ''));
        if ($template !== '') {
            return $template;
        }

        return trim((string) config(
            "wise-notification.channels.sms.{$provider}.template_map." . self::TEMPLATE_KEY,
            ''
        ));
    }
}
