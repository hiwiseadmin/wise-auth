<?php
declare(strict_types=1);

namespace wise\login\test;

use PHPUnit\Framework\TestCase;
use wise\login\contract\TotpUserInterface;
use wise\login\twofactor\EmailTwoFactorDriver;
use wise\login\twofactor\SmsTwoFactorDriver;
use wise\login\twofactor\TwoFactorChannelRegistry;
use wise\login\twofactor\TwoFactorDriverInterface;

/**
 * 2FA 备选通道（邮箱 / 短信验证码）测试
 *
 * 覆盖：注册表增删查、目标解析（邮箱小写 / 手机号归一化）、
 * 通道可用性判定（默认关闭 + 依赖/参数缺失时不可用）。
 * 真实投递（CodeManager / NotificationManager）需外部服务，不在单测范围。
 */
class TwoFactorChannelTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        wise_auth_test_reset();
        TwoFactorChannelRegistry::reset();
    }

    protected function tearDown(): void
    {
        TwoFactorChannelRegistry::reset();
        parent::tearDown();
    }

    public function testRegistryRegisterGetAndReset(): void
    {
        $driver = new EmailTwoFactorDriver();

        TwoFactorChannelRegistry::register($driver);

        $this->assertSame($driver, TwoFactorChannelRegistry::get('email'));
        $this->assertNull(TwoFactorChannelRegistry::get('sms'));
        $this->assertArrayHasKey('email', TwoFactorChannelRegistry::all());

        TwoFactorChannelRegistry::forget('email');
        $this->assertNull(TwoFactorChannelRegistry::get('email'));
    }

    public function testRegistryAvailableFiltersUnavailableDrivers(): void
    {
        TwoFactorChannelRegistry::register(new FakeTwoFactorDriver('fake_on', true));
        TwoFactorChannelRegistry::register(new FakeTwoFactorDriver('fake_off', false));

        $available = TwoFactorChannelRegistry::available();

        $this->assertArrayHasKey('fake_on', $available);
        $this->assertArrayNotHasKey('fake_off', $available);
    }

    public function testEmailDriverUnavailableByDefault(): void
    {
        $this->assertFalse((new EmailTwoFactorDriver())->isAvailable());
        $this->assertFalse((new SmsTwoFactorDriver())->isAvailable());
    }

    public function testEmailDriverStillUnavailableWhenEnabledButSmtpMissing(): void
    {
        $GLOBALS['_test_config']['wise-auth']['login']['two_factor']['channels']['email']['enabled'] = true;

        $this->assertFalse((new EmailTwoFactorDriver())->isAvailable());
    }

    public function testEmailDriverNormalizesTargetToLowercase(): void
    {
        $user = new FakeTotpUser(['email' => '  Admin@Example.COM ']);

        $this->assertSame('admin@example.com', (new EmailTwoFactorDriver())->resolveTarget($user));
    }

    public function testSmsDriverNormalizesPhoneWithCountryCode(): void
    {
        $driver = new SmsTwoFactorDriver();

        $user = new FakeTotpUser(['mobile' => '138 0013-8000']);
        $this->assertSame('+8613800138000', $driver->resolveTarget($user));

        $user2 = new FakeTotpUser(['mobile' => '+14155550100']);
        $this->assertSame('+14155550100', $driver->resolveTarget($user2));

        $this->assertSame('', $driver->resolveTarget(new FakeTotpUser([])));
    }
}

/**
 * 测试用用户：仅实现 TotpUserInterface + getData（模拟模型）
 */
class FakeTotpUser implements TotpUserInterface
{
    /** @param array<string, mixed> $data */
    public function __construct(private array $data = [])
    {
    }

    public function getData(string $field): mixed
    {
        return $this->data[$field] ?? null;
    }

    public function getTotpLabel(): string
    {
        return 'fake';
    }

    public function getTotpUserType(): string
    {
        return 'fake';
    }

    public function getTotpSecret(): ?string
    {
        return null;
    }

    public function setTotpSecret(?string $secret): void
    {
    }

    public function getBackupCodes(): array
    {
        return [];
    }

    public function setBackupCodes(array $codes): void
    {
    }

    public function getRecoveryCodes(): array
    {
        return [];
    }

    public function setRecoveryCodes(array $codes): void
    {
    }

    public function isTotpEnabled(): bool
    {
        return true;
    }

    public function setTotpEnabled(bool $enabled): void
    {
    }
}

/**
 * 测试用驱动：只控制可用性，用于验证注册表过滤
 */
class FakeTwoFactorDriver implements TwoFactorDriverInterface
{
    public function __construct(private string $name, private bool $available)
    {
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function isAvailable(): bool
    {
        return $this->available;
    }

    public function resolveTarget(TotpUserInterface $user): string
    {
        return '';
    }

    public function sendCode(TotpUserInterface $user): array
    {
        return ['success' => false, 'error' => 'test'];
    }

    public function verify(TotpUserInterface $user, string $code): bool
    {
        return false;
    }

    public function skipForTrustedDevice(): bool
    {
        return true;
    }

    public function codeTtl(): int
    {
        return 300;
    }

    public function codeLength(): int
    {
        return 6;
    }
}
