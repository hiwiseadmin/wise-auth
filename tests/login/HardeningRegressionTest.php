<?php
declare(strict_types=1);

namespace wise\login\test;

use PHPUnit\Framework\TestCase;
use think\Request;
use wise\login\captcha\CaptchaManager;
use wise\login\ip\CidrMatcher;
use wise\login\middleware\CaptchaMiddleware;
use wise\login\middleware\LoginResultMiddleware;
use wise\login\middleware\TwoFactorMiddleware;
use wise\login\event\EventLogger;
use wise\login\totp\TotpManager;

/**
 * 安全加固回归用例
 */
class HardeningRegressionTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        \wise_auth_test_reset();
    }

    public function testXForwardedForResolvesRightToLeftBehindTrustedProxy(): void
    {
        $server = [
            'REMOTE_ADDR'          => '10.0.0.2',
            'HTTP_X_FORWARDED_FOR' => '1.1.1.1, 203.0.113.9, 10.0.0.2',
        ];

        $this->assertSame(
            '203.0.113.9',
            CidrMatcher::getClientIp($server, true, ['10.0.0.0/8'])
        );
    }

    public function testXForwardedForIgnoredWithoutTrustedProxy(): void
    {
        $server = [
            'REMOTE_ADDR'          => '203.0.113.7',
            'HTTP_X_FORWARDED_FOR' => '1.1.1.1',
        ];

        $this->assertSame('203.0.113.7', CidrMatcher::getClientIp($server, true, []));
    }

    public function testXForwardedForAllTrustedFallsBackToRemote(): void
    {
        $server = [
            'REMOTE_ADDR'          => '10.0.0.2',
            'HTTP_X_FORWARDED_FOR' => '10.0.0.3, 10.0.0.2',
        ];

        $this->assertSame(
            '10.0.0.2',
            CidrMatcher::getClientIp($server, true, ['10.0.0.0/8'])
        );
    }

    public function testCidrValidation(): void
    {
        $this->assertTrue(CidrMatcher::isValid('192.168.1.1'));
        $this->assertTrue(CidrMatcher::isValid('10.0.0.0/8'));
        $this->assertTrue(CidrMatcher::isValid('2001:db8::/32'));
        $this->assertFalse(CidrMatcher::isValid('999.1.1.1'));
        $this->assertFalse(CidrMatcher::isValid('10.0.0.0/33'));
        $this->assertFalse(CidrMatcher::isValid('not-an-ip'));
        $this->assertFalse(CidrMatcher::isValid(''));
    }

    public function testCaptchaCredentialsExtractThirdPartyFields(): void
    {
        $geetest = $this->postRequest([
            'lot_number'     => 'lot-1',
            'captcha_output' => 'out-1',
            'pass_token'     => 'token-1',
            'gen_time'       => '12345',
        ]);
        $credentials = CaptchaManager::extractCredentials($geetest);
        $decoded = json_decode($credentials['input'], true);
        $this->assertSame('lot-1', $decoded['lot_number']);
        $this->assertSame('out-1', $decoded['captcha_output']);

        $tencent = $this->postRequest(['ticket' => 't-1', 'randstr' => 'r-1']);
        $this->assertSame('t-1|r-1', CaptchaManager::extractCredentials($tencent)['input']);

        $hcaptcha = $this->postRequest(['h-captcha-response' => 'hc-token']);
        $this->assertSame('hc-token', CaptchaManager::extractCredentials($hcaptcha)['input']);

        $generic = $this->postRequest(['captcha_key' => 'k1', 'captcha_code' => 'abcd']);
        $this->assertSame(['key' => 'k1', 'input' => 'abcd'], CaptchaManager::extractCredentials($generic));
    }

    public function testCaptchaErrorResponseSetsHttpStatus(): void
    {
        $response = CaptchaMiddleware::jsonError('请输入验证码', [], 403);
        $this->assertSame(403, $response->code());
        $this->assertSame(400, CaptchaMiddleware::jsonError('bad')->code());
    }

    public function testLoginResultNormalizesArrayUsername(): void
    {
        $middleware = new LoginResultMiddleware();
        $method = new \ReflectionMethod($middleware, 'getUsername');
        $method->setAccessible(true);

        $arrayRequest = $this->postRequest(['username' => ['admin']]);
        $this->assertNull($method->invoke($middleware, $arrayRequest, ['username_input' => 'username']));

        $scalarRequest = $this->postRequest(['username' => '  admin  ']);
        $this->assertSame('admin', $method->invoke($middleware, $scalarRequest, ['username_input' => 'username']));
    }

    public function testTwoFactorMiddlewareBypassesChallengeAndLogoutPaths(): void
    {
        $GLOBALS['_test_config']['wise-auth']['login']['device_management']['fingerprint_salt'] = 'test-salt';
        $middleware = new TwoFactorMiddleware(
            new TotpManager([]),
            new EventLogger(\wise_auth_test_app())
        );
        $method = new \ReflectionMethod($middleware, 'shouldBypass');
        $method->setAccessible(true);

        $challenge = (new Request())->setPathinfo('auth/2fa/challenge');
        $this->assertTrue($method->invoke($middleware, $challenge));

        $logout = (new Request())->setPathinfo('login/logout');
        $this->assertTrue($method->invoke($middleware, $logout));

        $other = (new Request())->setPathinfo('auth/login/attempt/index');
        $this->assertFalse($method->invoke($middleware, $other));
    }

    private function postRequest(array $data): Request
    {
        return (new Request())
            ->setMethod('POST')
            ->withServer(['REQUEST_METHOD' => 'POST'])
            ->withPost($data);
    }

    public function testHelperGuardUsesActualFunctionNames(): void
    {
        require_once __DIR__ . '/../../src/login/helper.php';

        $this->assertTrue(function_exists('auth_login_captcha'));
        $this->assertTrue(function_exists('auth_login_captcha_check'));
        $this->assertTrue(function_exists('auth_login_event'));
        $this->assertTrue(function_exists('auth_login_route'));

        $source = (string) file_get_contents(__DIR__ . '/../../src/login/helper.php');
        $this->assertStringNotContainsString("function_exists('wise_login_security_", $source);
    }

    public function testAuthAuditLogMigrationExists(): void
    {
        $file = __DIR__ . '/../../database/migrations/20261221154500_create_auth_audit_log_table.php';
        $this->assertFileExists($file);

        $source = (string) file_get_contents($file);
        $this->assertStringContainsString('auth_audit_log', $source);
        $this->assertStringContainsString("Column::string('action'", $source);
        $this->assertStringContainsString("Column::integer('operator_id'", $source);
        $this->assertStringContainsString("Column::dateTime('create_time'", $source);
    }
}
