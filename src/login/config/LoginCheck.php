<?php
declare(strict_types=1);

namespace wise\login\config;

use wise\support\config\CheckLevel;
use wise\support\config\CheckResult;
use wise\support\config\ConfigCheckInterface;

/**
 * wise-auth 登录安全配置检测
 *
 * 检测两类「装好但跑不起来」的问题：
 *  1. 设备指纹盐值仍是默认值（安全强度不足）；
 *  2. 开启了邮箱/短信 2FA，但投递链路的依赖或参数缺失
 *     （缺 SMTP、缺短信 SDK、缺签名/模板），表现为「用户永远收不到验证码」。
 *
 * 通道默认关闭，因此常规安装不会因未配置 SMTP/短信而报错。
 */
class LoginCheck implements ConfigCheckInterface
{
    private const DEFAULT_FINGERPRINT_SALT = 'change-me-to-random-string';

    /** 2FA 短信模板在 template_map 中的键（与其他业务场景区分） */
    private const SMS_TEMPLATE_KEY = 'login_verify_code';

    public function __construct(
        private readonly \think\Config $config,
    ) {
    }

    public function id(): string
    {
        return 'wise-auth.login:salt';
    }

    public function package(): string
    {
        return 'wise-auth.login';
    }

    public function level(): CheckLevel
    {
        return CheckLevel::ERROR;
    }

    public function check(): CheckResult
    {
        $salt = (string) $this->config->get('wise-auth.login.device_management.fingerprint_salt', '');

        if ($salt === self::DEFAULT_FINGERPRINT_SALT || $salt === '') {
            return CheckResult::fail(
                'WISE_LOGIN_FINGERPRINT_SALT 仍为默认值或未设置，设备指纹安全强度不足',
                '请在 .env 中设置 WISE_LOGIN_FINGERPRINT_SALT 为随机字符串'
            );
        }

        return $this->checkTwoFactorChannels();
    }

    /**
     * 校验邮箱/短信 2FA 的投递前置条件
     */
    private function checkTwoFactorChannels(): CheckResult
    {
        $emailEnabled = (bool) $this->config->get('wise-auth.login.two_factor.channels.email.enabled', false);
        $smsEnabled   = (bool) $this->config->get('wise-auth.login.two_factor.channels.sms.enabled', false);

        if (!$emailEnabled && !$smsEnabled) {
            return CheckResult::ok();
        }

        // 验证码的生成/校验/频控由 wise-notification 的 CodeManager 负责
        if (!class_exists(\wise\notification\CodeManager::class)) {
            return CheckResult::fail(
                '已启用邮箱/短信 2FA，但 wise-notification 未安装，验证码无法生成与校验',
                'composer require wiseadmin/wise-notification'
            );
        }

        $problems = [];
        $hints    = [];

        if ($emailEnabled) {
            [$problem, $hint] = $this->checkEmailChannel();
            if ($problem !== null) {
                $problems[] = $problem;
                $hints[]    = $hint;
            }
        }

        if ($smsEnabled) {
            [$problem, $hint] = $this->checkSmsChannel();
            if ($problem !== null) {
                $problems[] = $problem;
                $hints[]    = $hint;
            }
        }

        if ($problems !== []) {
            return CheckResult::fail(implode('；', $problems), implode('；', $hints));
        }

        return CheckResult::ok();
    }

    /**
     * @return array{0: string|null, 1: string|null} [问题描述, 修复建议]
     */
    private function checkEmailChannel(): array
    {
        if (!class_exists(\PHPMailer\PHPMailer\PHPMailer::class)) {
            return [
                '已启用邮箱 2FA，但 PHPMailer 未安装',
                'composer require phpmailer/phpmailer',
            ];
        }

        $host = trim((string) $this->config->get('wise-notification.channels.email.host', ''));
        $from = trim((string) $this->config->get('wise-notification.channels.email.from.address', ''));

        if ($host === '' || $from === '') {
            return [
                '已启用邮箱 2FA，但 SMTP 参数缺失（host 或发件人 from.address 为空）',
                '在 .env 配置 SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASS / MAIL_FROM（见 wise-notification 配置）',
            ];
        }

        return [null, null];
    }

    /**
     * @return array{0: string|null, 1: string|null} [问题描述, 修复建议]
     */
    private function checkSmsChannel(): array
    {
        $provider = strtolower(trim((string) $this->config->get('wise-notification.channels.sms.provider', 'aliyun')));

        $sdkClass = match ($provider) {
            'aliyun'  => \AlibabaCloud\SDK\Dysmsapi\V20170525\Dysmsapi::class,
            'tencent' => \TencentCloud\Sms\V20210111\SmsClient::class,
            default   => null,
        };

        if ($sdkClass === null) {
            return [
                "已启用短信 2FA，但短信服务商不受支持（provider={$provider}）",
                '将 wise-notification.channels.sms.provider 设为 aliyun 或 tencent',
            ];
        }

        if (!class_exists($sdkClass)) {
            $package = $provider === 'aliyun' ? 'alibabacloud/dysmsapi' : 'tencentcloud/sms';

            return [
                "已启用短信 2FA，但 {$provider} 短信 SDK 未安装",
                "composer require {$package}",
            ];
        }

        $signName = trim((string) $this->config->get("wise-notification.channels.sms.{$provider}.sign_name", ''));
        $template = trim((string) $this->config->get('wise-auth.login.two_factor.channels.sms.template_code', ''));
        if ($template === '') {
            $template = trim((string) $this->config->get(
                "wise-notification.channels.sms.{$provider}.template_map." . self::SMS_TEMPLATE_KEY,
                ''
            ));
        }

        if ($signName === '' || $template === '') {
            return [
                '已启用短信 2FA，但短信签名或登录验证码模板未配置',
                "配置 wise-notification.channels.sms.{$provider}.sign_name，并在 wise-auth.login.two_factor.channels.sms.template_code 填写模板 Code（或写入 template_map." . self::SMS_TEMPLATE_KEY . '）',
            ];
        }

        return [null, null];
    }
}
