<?php
declare(strict_types=1);

namespace wise\login\twofactor;

/**
 * 2FA 备选通道注册表（worker 级）
 *
 * 为什么不放进容器实例：驱动注册发生在 ServiceProvider::boot()，而
 * 常驻运行时（Swoole/Workerman）每个请求都会重建请求级容器实例，
 * 写进实例的注册内容会在下一个请求丢失 —— 表现为「注册了通道，运行时却说不可用」。
 * 与 wise-notification 的 NotificationManager::extend() 采用同一策略。
 */
final class TwoFactorChannelRegistry
{
    /** @var array<string, TwoFactorDriverInterface> */
    private static array $drivers = [];

    public static function register(TwoFactorDriverInterface $driver): void
    {
        self::$drivers[$driver->getName()] = $driver;
    }

    public static function get(string $name): ?TwoFactorDriverInterface
    {
        return self::$drivers[$name] ?? null;
    }

    /**
     * 已注册的全部驱动（name => driver）
     *
     * @return array<string, TwoFactorDriverInterface>
     */
    public static function all(): array
    {
        return self::$drivers;
    }

    /**
     * 当前站点可用的驱动（name => driver）
     *
     * @return array<string, TwoFactorDriverInterface>
     */
    public static function available(): array
    {
        return array_filter(
            self::$drivers,
            static fn (TwoFactorDriverInterface $driver): bool => $driver->isAvailable()
        );
    }

    public static function forget(string $name): void
    {
        unset(self::$drivers[$name]);
    }

    /**
     * 仅用于测试隔离
     */
    public static function reset(): void
    {
        self::$drivers = [];
    }
}
