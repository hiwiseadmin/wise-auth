# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.0.5] - 2026-12-26

### 新增
- 新增管理员 2FA 自助设置接口与后台页面：`/admin/auth/2fa/settings`（个人资料「账户安全」卡片入口），提供 `status` / `setup` / `enable` / `disable` / `reset` / `backup-codes` 端点；支持扫码绑定、验证动态码启用、关闭 2FA、重置密钥重新绑定、一次性展示/重新生成备份码，敏感操作需校验当前动态码或备份码并按用户限流，写入安全事件日志。
- 新增后台 2FA 挑战页与校验/发码端点：`GET /admin/auth/2fa/challenge`、`POST /admin/auth/2fa/verify`、`POST /admin/auth/2fa/send`，支持 TOTP、备份码及邮箱/短信验证码通道。
- 新增邮箱 / 短信验证码作为 TOTP 之外的 2FA 方式，支持「记住本次选择」；投递目标只从用户资料解析，不接受请求参数指定；`LoginCheck` 启用前校验通知包、SMTP 参数、短信 SDK 与签名/模板配置，缺失即报错并给出修复命令。
- 新增纯 PHP 二维码生成器 `wise\login\totp\QrCode`（支持 PNG/SVG data URI）：未安装 `wise-qrcode` 时也能输出可扫描的 2FA 二维码，不再退回占位 SVG。
- 新增配置 `two_factor.channels.email` / `two_factor.channels.sms`（默认关闭）与迁移 `20261210153000_add_two_factor_channel_to_totp_configs.php`、`20261221154500_create_auth_audit_log_table.php`（角色/权限/分配变更审计表），升级后需执行迁移。

### 安全修复
- 修复可信代理下 `X-Forwarded-For` 解析方向：从右向左跳过可信代理取真实客户端 IP，防止伪造前置值绕过 IP 黑名单/失败锁定/验证码限流。
- 修复 `HasRoles::syncRoles()` 绕过 RBAC2 约束与审计的问题：改为事务内替换角色并按最终角色集合执行约束检查，触发同步事件并写审计日志；禁用/过期角色不再授予权限或参与继承。
- 修复角色授权一致性与 RBAC2 约束：互斥/前置/基数同时支持角色字段与配置规则，过滤过期与禁用角色；角色权限变更自动清缓存并递增权限版本。
- 修复数组 `username` 入参触发 TypeError 导致失败计数/锁定/审计整体跳过的问题。

### 变更
- 验证码策略（长度 / 有效期 / 重发冷却 / 每日上限 / 失败次数）改由 `wise-notification` 的 `CodeManager` 统一管理，本包不再重复声明相关配置；2FA 日志通道默认由 `wise_login` 改为 `file`。
- 邮箱 2FA 通道默认关闭；登录失败计数默认存储由 `cache` 改为 `database`（多机/重启后仍生效）。
- 后台安全管理路由限制方法：只读页面/列表使用 GET，状态变更仅接受 POST（删除兼容 DELETE），避免 GET 触发写操作绕过全局 CSRF。

### 修复
- 修复 Web 端 2FA 链路：提供默认用户解析器（宿主可覆盖），解析器缺失且有登录态时 fail-closed；挑战/校验/登出端点正确放行，`/admin/auth/2fa/*` 接入包内 CSRF 令牌校验。
- 修复验证码第三方驱动契约：统一提取 GD/Geetest v4/腾讯云/hCaptcha 字段（含 `lot_number` 等结构化参数），`BehaviorCaptchaDriver` 改为 Geetest v4 兼容别名，`CaptchaMiddleware::jsonError()` 正确设置 HTTP 状态码。
- 修复 IP 黑白名单保存未校验 CIDR、后台批量删除只认单 ID、设备重命名缺入口、TOTP 强制关闭/重置密钥未校验超级管理员、安全事件清理缺审计记录等问题；`Recovery` 命令支持按 `--user` 用户名解析用户 ID。
- 修复 `TotpManager` / `BackupCodeManager` 配置静默失效的问题：`issuer` / `digits` / `period` / `algorithm` / `backup_codes_count` 等现改为显式传入配置。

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

[1.0.4]: https://github.com/hiwiseadmin/wise-auth/releases/tag/v1.0.4

[Unreleased]: https://github.com/hiwiseadmin/wise-auth/compare/v1.0.5...HEAD
[1.0.5]: https://github.com/hiwiseadmin/wise-auth/releases/tag/v1.0.5
