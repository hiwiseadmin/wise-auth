<?php
declare(strict_types=1);

namespace wise\login\twofactor;

use wise\login\contract\TotpUserInterface;
use wise\notification\CodeManager;
use wise\notification\contract\BatchSendResult;
use wise\notification\contract\Message;
use wise\notification\contract\Notifiable;
use wise\notification\contract\SendResult;
use wise\notification\NotificationManager;
use wise\support\context\ContextualLogger;

/**
 * 一次性验证码 2FA 驱动基类（邮箱 / 短信共用）
 *
 * 职责划分：
 *  - 本类：选择通道、解析投递目标、组装消息、调用通知通道投递；
 *  - wise-notification 的 {@see CodeManager}：验证码的生成 / 缓存 / 冷却 /
 *    每日上限 / 失败次数 / 一次性消费（本类不再自建一套码策略）。
 *
 * 安全约束：
 *  - 投递目标只从用户资料解析（Notifiable 路由 → 配置字段），不接受外部入参；
 *  - 发送失败时回滚频控（CodeManager::release），避免用户白等冷却与损耗当日额度；
 *  - 对外只返回通用错误文案，具体渠道错误写日志，防止泄露 SMTP/短信网关细节。
 */
abstract class AbstractCodeDriver implements TwoFactorDriverInterface
{
    /**
     * 通知通道名（email / sms），同时作为配置键 two_factor.channels.{name}
     */
    abstract protected function channel(): string;

    /**
     * 验证码场景标识（CodeManager 缓存键前缀的一部分）
     */
    abstract protected function scene(): string;

    /**
     * 通道级前置条件：依赖是否安装、SMTP / 短信签名模板是否配置
     */
    abstract protected function channelReady(): bool;

    /**
     * 组装投递消息
     *
     * @param string $code 明文验证码
     * @return array{0: string, 1: string, 2: array} [标题, 正文, 附加数据]
     */
    abstract protected function buildMessage(string $code): array;

    /**
     * 用户未绑定目标时的提示文案
     */
    abstract protected function missingTargetMessage(): string;

    /**
     * 目标规范化（发送与校验必须使用同一套规范化规则，否则缓存键不一致）
     */
    protected function normalizeTarget(string $target): string
    {
        return trim($target);
    }

    public function getName(): string
    {
        return $this->channel();
    }

    /**
     * 本通道的配置节（two_factor.channels.{channel}）
     *
     * @return array<string, mixed>
     */
    protected function channelConfig(): array
    {
        $channels = (array) config('wise-auth.login.two_factor.channels', []);
        $config   = (array) ($channels[$this->channel()] ?? []);

        return $config + ['enabled' => false, 'target_field' => ''];
    }

    public function isAvailable(): bool
    {
        if (!(bool) ($this->channelConfig()['enabled'] ?? false)) {
            return false;
        }

        if (!class_exists(CodeManager::class)) {
            return false;
        }

        return $this->channelReady();
    }

    public function resolveTarget(TotpUserInterface $user): string
    {
        if ($user instanceof Notifiable) {
            $target = $user->routeNotificationFor($this->channel());
            $target = is_array($target) ? (string) ($target[0] ?? '') : (string) $target;

            if ($target !== '') {
                return $this->normalizeTarget($target);
            }
        }

        $field = (string) ($this->channelConfig()['target_field'] ?? '');
        if ($field !== '' && method_exists($user, 'getData')) {
            $value = $user->getData($field);

            if (is_scalar($value) && (string) $value !== '') {
                return $this->normalizeTarget((string) $value);
            }
        }

        return '';
    }

    public function sendCode(TotpUserInterface $user): array
    {
        $target = $this->resolveTarget($user);
        if ($target === '') {
            return ['success' => false, 'error' => $this->missingTargetMessage()];
        }

        if (!$this->isAvailable()) {
            return ['success' => false, 'error' => '该验证方式暂不可用，请选择其他方式'];
        }

        if (!$user instanceof Notifiable) {
            return ['success' => false, 'error' => '当前账号不支持接收验证码'];
        }

        $codeManager = app(CodeManager::class);

        $check = $codeManager->canSend($this->scene(), $target);
        if (!$check['allowed']) {
            return [
                'success'     => false,
                'error'       => $check['reason'],
                'retry_after' => (int) $check['retry_after'],
            ];
        }

        try {
            $code = $codeManager->generate($this->scene(), $target);
            [$title, $content, $data] = $this->buildMessage($code);

            $manager = app(NotificationManager::class);
            $result  = $manager
                ->channel($this->channel())
                ->sync()
                ->priority(Message::PRIORITY_URGENT)
                ->send($user, new Message(title: $title, content: $content, data: $data));

            $failed = $result instanceof BatchSendResult
                ? $result->failedCount > 0
                : ($result === null || !$result->success);

            if ($failed) {
                $codeManager->release($this->scene(), $target);
                $this->logFailure(
                    $result instanceof SendResult ? (string) ($result->error ?? '') : '通道未返回结果'
                );

                return ['success' => false, 'error' => '验证码发送失败，请稍后重试'];
            }

            return ['success' => true];
        } catch (\Throwable $e) {
            try {
                $codeManager->release($this->scene(), $target);
            } catch (\Throwable) {
            }

            $this->logFailure($e->getMessage());

            return ['success' => false, 'error' => '验证码发送失败，请稍后重试'];
        }
    }

    public function verify(TotpUserInterface $user, string $code): bool
    {
        $target = $this->resolveTarget($user);
        if ($target === '' || !class_exists(CodeManager::class)) {
            return false;
        }

        try {
            return app(CodeManager::class)->verify($this->scene(), $target, $code);
        } catch (\Throwable $e) {
            $this->logFailure('verify: ' . $e->getMessage());

            return false;
        }
    }

    public function skipForTrustedDevice(): bool
    {
        return (bool) config('wise-auth.login.two_factor.skip_for_trusted_device', true);
    }

    public function codeTtl(): int
    {
        return max(60, (int) config('wise-notification.code.ttl', 300));
    }

    public function codeLength(): int
    {
        $length = (int) config('wise-notification.code.length', 6);

        return max(4, min(8, $length));
    }

    /**
     * 记录渠道侧的真实错误（不返回给前端，避免泄露 SMTP / 短信网关信息）
     */
    protected function logFailure(string $message): void
    {
        try {
            $channel = (string) config('wise-auth.login.two_factor.log_channel', 'file');
            ContextualLogger::channel($channel)->error(
                sprintf('[2FA:%s] %s', $this->channel(), $message)
            );
        } catch (\Throwable) {
        }
    }
}
