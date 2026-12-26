<?php
declare(strict_types=1);

namespace wise\login\test;

use PHPUnit\Framework\TestCase;
use wise\login\totp\QrCode;
use wise\login\totp\TotpManager;

/**
 * 内置纯 PHP 二维码生成测试
 */
class QrCodeTest extends TestCase
{
    private const OTPAUTH_URI = 'otpauth://totp/WiseAdmin:admin?secret=JBSWY3DPEHPK3PXP&issuer=WiseAdmin&algorithm=SHA1&digits=6&period=30';

    public function testMatrixMatchesReference(): void
    {
        $cases = [
            [self::OTPAUTH_URI, 41, 'fe4d648cde941e7651d469c37ea7727729821fe8769864bfdf94d151c6ca3547'],
            ['hello', 21, '52a7aa67e7296ede539d6be86579c7180e3b6d417445712ae8bd314c1818458a'],
        ];

        foreach ($cases as [$text, $expectedSize, $expectedHash]) {
            $matrix = QrCode::matrix($text);
            $this->assertCount($expectedSize, $matrix);
            $rows = implode("\n", array_map(
                static fn (array $row): string => implode('', array_map(
                    static fn (bool $v): string => $v ? '1' : '0',
                    $row
                )),
                $matrix
            ));
            $this->assertSame($expectedHash, hash('sha256', $rows));
        }
    }

    public function testFinderPatternStructure(): void
    {
        $matrix = QrCode::matrix('hello');
        $size = count($matrix);

        $this->assertTrue($matrix[0][0]);
        $this->assertTrue($matrix[0][6]);
        $this->assertFalse($matrix[1][1]);
        $this->assertTrue($matrix[3][3]);
        $this->assertFalse($matrix[0][7]);
        $this->assertFalse($matrix[7][0]);
        $this->assertTrue($matrix[$size - 1][$size - 1]);
    }

    public function testDataUriIsRealQrNotPlaceholder(): void
    {
        $uri = QrCode::toDataUri(self::OTPAUTH_URI);

        if (str_starts_with($uri, 'data:image/png;base64,')) {
            $png = base64_decode(substr($uri, strlen('data:image/png;base64,')), true);
            $this->assertIsString($png);
            $this->assertStringStartsWith("\x89PNG\r\n\x1a\n", $png);
            return;
        }

        $this->assertStringStartsWith('data:image/svg+xml;base64,', $uri);
        $svg = base64_decode(substr($uri, strlen('data:image/svg+xml;base64,')), true);
        $this->assertIsString($svg);
        $this->assertStringContainsString('<svg', $svg);
        $this->assertStringContainsString('<path d="M', $svg);
    }

    public function testTotpManagerUsesBuiltInQrFallback(): void
    {
        $manager = new TotpManager();
        $user = new class implements \wise\login\contract\TotpUserInterface {
            public function getTotpLabel(): string { return 'admin'; }
            public function getTotpUserType(): string { return 'admin'; }
            public function getTotpSecret(): ?string { return 'JBSWY3DPEHPK3PXP'; }
            public function setTotpSecret(?string $secret): void {}
            public function getBackupCodes(): array { return []; }
            public function setBackupCodes(array $codes): void {}
            public function getRecoveryCodes(): array { return []; }
            public function setRecoveryCodes(array $codes): void {}
            public function isTotpEnabled(): bool { return true; }
            public function setTotpEnabled(bool $enabled): void {}
        };

        $uri = $manager->getQrDataUri($user);
        $this->assertStringStartsWith('data:image/', $uri);
        $encoded = substr($uri, strpos($uri, ',') + 1);
        $decoded = base64_decode($encoded, true);
        $this->assertIsString($decoded);
        $this->assertStringNotContainsString('QR placeholder', $decoded);
    }

    public function testTooLongTextThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        QrCode::matrix(str_repeat('a', 520));
    }
}
