# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.0.4] - 2026-11-30

### Added
- 包内自带 OFL TrueType 验证码字体（`resources/fonts/captcha.ttf`），无系统字体时不再退化为极小的位图字。
- 新增 `CaptchaPolicy`：登录失败达阈值后在 Session 打标，登录页刷新仍显示验证码，登录成功后清除；计数衰减或管理员清空锁定时自动消失。

### Changed
- `login_guard.require_captcha_after_failures` 默认值由 2 改为 1；可设 0 表示每次登录都需要验证码。

## [1.0.3] - 2026-11-25

### Fixed
- 缓存读写失败不再中断菜单同步；缓存仅作加速层，失败只记录降级日志。
- 极简 CLI / 测试环境下超管判定不再报错。

## [1.0.0] - 2024-01-01

- Initial release

[1.0.0]: https://github.com/hiwiseadmin/wise-auth/releases/tag/v1.0.0

[1.0.3]: https://github.com/hiwiseadmin/wise-auth/releases/tag/v1.0.3

[Unreleased]: https://github.com/hiwiseadmin/wise-auth/compare/v1.0.4...HEAD
[1.0.4]: https://github.com/hiwiseadmin/wise-auth/releases/tag/v1.0.4
