<?php
declare(strict_types=1);

namespace wise\login\test;

use PHPUnit\Framework\TestCase;
use wise\login\contract\TotpUserInterface;
use wise\login\totp\TotpManager;
use wise\login\twofactor\TwoFactorChannelRegistry;
use wise\login\twofactor\TwoFactorDriverInterface;
use wise\login\twofactor\TwoFactorService;

/**
 * 2FA 编排服务测试
 *
 * 覆盖：可选方式计算、默认方式回退、发码/验码路由、记住用户选择。
 * 驱动以记录型替身代替，真实投递（SMTP / 短信网关）不在单测范围。
 */
class TwoFactorServiceTest extends TestCase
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

    public function testAvailableNamesRequireEnabledUserAndBoundTarget(): void
    {
        TwoFactorChannelRegistry::register(new RecordingDriver('email', true, 'email'));
        TwoFactorChannelRegistry::register(new RecordingDriver('sms', true, 'mobile'));

        $service = $this->service();

        $user = new ServiceFakeUser(true, ['email' => 'a@example.com']);
        $this->assertSame(['totp', 'email'], $service->availableNames($user));

        $off = new ServiceFakeUser(false, ['email' => 'a@example.com']);
        $this->assertSame([], $service->availableNames($off));
    }

    public function testDefaultChannelPrefersSavedChoiceThenFallsBack(): void
    {
        TwoFactorChannelRegistry::register(new RecordingDriver('email', true, 'email'));

        $service = $this->service();

        $preferred = new ServiceFakeUser(true, ['email' => 'a@example.com'], 'email');
        $this->assertSame('email', $service->defaultChannel($preferred));

        $stale = new ServiceFakeUser(true, ['email' => 'a@example.com'], 'sms');
        $this->assertSame('totp', $service->defaultChannel($stale));
    }

    public function testChannelsMarksDefaultOption(): void
    {
        TwoFactorChannelRegistry::register(new RecordingDriver('email', true, 'email'));

        $channels = $this->service()->channels(
            new ServiceFakeUser(true, ['email' => 'a@example.com'], 'email')
        );

        $names = array_column($channels, 'name');
        $this->assertSame(['totp', 'email'], $names);

        $defaults = array_column(array_filter($channels, static fn (array $c): bool => $c['default']), 'name');
        $this->assertSame(['email'], array_values($defaults));
    }

    public function testSendRejectsTotpAndRoutesOthersToDriver(): void
    {
        $driver = new RecordingDriver('email', true, 'email');
        TwoFactorChannelRegistry::register($driver);

        $service = $this->service();
        $user    = new ServiceFakeUser(true, ['email' => 'a@example.com']);

        $totpResult = $service->send($user, 'totp');
        $this->assertFalse($totpResult['success']);

        $result = $service->send($user, 'email');
        $this->assertTrue($result['success']);
        $this->assertSame(1, $driver->sendCount);

        $this->assertFalse($service->send($user, 'sms')['success']);
    }

    public function testVerifyRoutesToDriverAndRememberPersistsChoice(): void
    {
        $driver = new RecordingDriver('email', true, 'email');
        TwoFactorChannelRegistry::register($driver);

        $service = $this->service();
        $user    = new ServiceFakeUser(true, ['email' => 'a@example.com']);

        $driver->verifyResult = true;
        $this->assertTrue($service->verify($user, 'email', '123456'));
        $this->assertSame('123456', $driver->lastCode);

        $service->remember($user, 'email');
        $this->assertSame('email', $user->getTwoFactorChannel());
        $this->assertSame(1, $user->saveCount);
    }

    private function service(): TwoFactorService
    {
        return new TwoFactorService(new TotpManager());
    }
}

/**
 * 测试用驱动：记录调用次数与参数，可控制可用性与校验结果
 */
class RecordingDriver implements TwoFactorDriverInterface
{
    public int $sendCount = 0;

    public string $lastCode = '';

    public bool $verifyResult = false;

    public function __construct(
        private string $name,
        private bool $available,
        private string $targetField,
    ) {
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
        if ($this->targetField === '' || !method_exists($user, 'getData')) {
            return '';
        }

        return (string) ($user->getData($this->targetField) ?? '');
    }

    public function sendCode(TotpUserInterface $user): array
    {
        $this->sendCount++;

        return ['success' => true];
    }

    public function verify(TotpUserInterface $user, string $code): bool
    {
        $this->lastCode = $code;

        return $this->verifyResult;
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

/**
 * 测试用用户：覆盖 TotpUserInterface + 首选通道读写
 */
class ServiceFakeUser implements TotpUserInterface
{
    public int $saveCount = 0;

    /** @param array<string, string> $targets */
    public function __construct(
        private bool $totpEnabled,
        private array $targets = [],
        private string $preferred = 'totp',
    ) {
    }

    public function getData(string $field): mixed
    {
        return $this->targets[$field] ?? null;
    }

    public function getTwoFactorChannel(): string
    {
        return $this->preferred;
    }

    public function setTwoFactorChannel(string $channel): bool
    {
        $this->preferred = $channel;

        return true;
    }

    public function saveTotpConfig(): bool
    {
        $this->saveCount++;

        return true;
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
        return $this->totpEnabled;
    }

    public function setTotpEnabled(bool $enabled): void
    {
        $this->totpEnabled = $enabled;
    }
}
