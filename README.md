# wiseadmin/wise-auth

> 适用：WiseAdmin 1.0+ / PHP 8.1+ / ThinkPHP 8
> 状态：稳定
> 可独立使用：核心 RBAC 与登录安全服务可在 ThinkPHP 8 项目中使用；后台「安全管理」页面与 2FA 挑战页依赖标准后台视图壳（`app\admin\controller\BaseController` 与 `__WISE_VIEW__`），脱离 WiseAdmin 宿主时这些页面路由不会注册
> 直接依赖：`topthink/framework`、`topthink/think-orm`、`wiseadmin/wise-support`
> 可选依赖：`wiseadmin/wise-notification`、`wiseadmin/wise-qrcode`、`phpmailer/phpmailer`、`alibabacloud/dysmsapi`、`tencentcloud/sms`、`ext-gd`、`ext-redis`、`topthink/think-migration`
> 生态入口：[WiseAdmin 框架](https://www.wiseadmin.top/) · [文档](https://docs.wiseadmin.top/) · Demo：`composer create-project wiseadmin/framework`

面向 ThinkPHP 8 的通用权限管理包，包含两个命名空间：

- `wise\auth`：RBAC 权限系统（角色、权限、多用户类型、角色继承 RBAC1、职责分离约束 RBAC2、数据权限）
- `wise\login`：登录安全（图形/第三方验证码、IP 黑白名单、失败锁定、TOTP 与邮箱/短信双因素认证、设备管理、安全事件日志、登录异常检测）

[![PHP Version](https://img.shields.io/badge/php-%3E%3D8.1-blue)](https://www.php.net/)
[![ThinkPHP](https://img.shields.io/badge/thinkphp-%5E8.0-green)](https://www.thinkphp.cn/)
[![License](https://img.shields.io/badge/license-Apache%202.0-brightgreen)](LICENSE)
[![Packagist](https://img.shields.io/badge/packagist-wiseadmin%2Fwise--auth-orange)](https://packagist.org/packages/wiseadmin/wise-auth)

---

## 目录

- [核心特性](#核心特性)
- [环境要求与可选依赖](#环境要求与可选依赖)
- [安装与初始化](#安装与初始化)
- [配置说明](#配置说明)
- [RBAC 权限系统](#rbac-权限系统)
  - [用户模型接入](#用户模型接入)
  - [权限检查](#权限检查)
  - [角色管理](#角色管理)
  - [中间件集成](#中间件集成)
  - [超级管理员](#超级管理员)
  - [角色继承（RBAC1）](#角色继承rbac1)
  - [约束检查（RBAC2）](#约束检查rbac2)
  - [数据权限](#数据权限)
  - [权限来源](#权限来源)
  - [审计日志](#审计日志)
- [登录安全](#登录安全)
  - [验证码](#验证码)
  - [IP 黑白名单](#ip-黑白名单)
  - [登录失败锁定](#登录失败锁定)
  - [双因素认证（2FA）](#双因素认证2fa)
  - [设备管理与记住设备](#设备管理与记住设备)
  - [登录异常检测](#登录异常检测)
  - [登录 CSRF 与来源校验](#登录-csrf-与来源校验)
  - [后台安全管理页面](#后台安全管理页面)
- [事件与日志](#事件与日志)
- [命令行工具](#命令行工具)
- [数据库表结构](#数据库表结构)
- [目录结构](#目录结构)
- [最佳实践](#最佳实践)
- [依赖关系](#依赖关系)
- [License](#license)

---

## 核心特性

**RBAC（`wise\auth`）**

- 标准 RBAC：用户 → 角色 → 权限三层模型，支持多应用、多用户类型（admin/member 等）
- 角色继承（RBAC1）：父子角色树、无限层级（可限制最大深度）、循环检测
- 职责分离约束（RBAC2）：互斥角色（mutex 字段或配置规则）、基数限制（max_members 字段或配置规则）、前置角色、最大层级/子角色数
- 多来源权限：数据库、配置文件、控制器 `#[AuthPermission]` Attribute
- 缓存优化：用户权限、路由匹配、角色权限均带缓存；角色/权限变更自动清理并递增权限版本
- 路由权限中间件：自动路由匹配、黑白名单、登录态/权限版本校验、未授权响应策略
- 数据权限：`DataScope` 行级过滤与自定义策略
- 事件与审计：`RoleChanged`、`PermissionChanged`、角色分配/移除/同步事件，写入 `auth_audit_log`

**登录安全（`wise\login`）**

- 验证码：GD 图形验证码（内置 OFL 字体）、Geetest v4、腾讯云验证码、hCaptcha；生成限流与断路器
- IP 黑白名单：配置/数据库双提供器，支持 IPv4/IPv6 CIDR、可信代理 `X-Forwarded-For` 安全解析
- 失败锁定：渐进式锁定时长、三种存储（database/redis/cache）、多维度 scope、手动解锁
- 双因素认证：TOTP（重放保护、备份码、恢复码）、邮箱/短信验证码通道、Web 挑战页/校验/发码端点
- 设备管理：设备指纹、信任设备、记住设备 Cookie、新设备登录提醒
- 安全事件：数据库 + 文件日志 + 事件派发；邮件通知监听器
- 登录异常检测：异地 IP、新设备+新 IP、异常时段、频率异常

---

## 环境要求与可选依赖

| 依赖 | 版本/说明 |
|:--|:--|
| PHP | >= 8.1 |
| ThinkPHP | ^8.0（`topthink/framework`、`topthink/think-orm`） |
| wiseadmin/wise-support | 1.0.* |

可选依赖（缺失时相关能力降级或不可用，不影响 RBAC 核心）：

| 包/扩展 | 用途 |
|:--|:--|
| `wiseadmin/wise-notification` | 邮箱/短信 2FA 验证码发送（`CodeManager`）与安全通知邮件 |
| `phpmailer/phpmailer` | 邮箱通道 / 通知邮件 |
| `alibabacloud/dysmsapi` 或 `tencentcloud/sms` | 短信 2FA / 短信通道 |
| `wiseadmin/wise-qrcode` | 可选：优先用于 TOTP 绑定二维码生成（未安装时由包内纯 PHP 生成器输出可扫描 PNG/SVG） |
| `ext-gd` | GD 图形验证码驱动 |
| `ext-redis` | Redis 失败计数存储、原子限流/TOTP 重放保护 |
| `topthink/think-migration` | 执行包内 database/migrations 迁移（^3.0） |

---

## 安装与初始化

```bash
composer require wiseadmin/wise-auth

php think vendor:publish   # 发布 config/wise-auth.php 与公共静态资源到 public/statics/plugins/wise-auth
php think migrate:run      # 创建 RBAC、登录安全与审计日志数据表
```

迁移会创建 10 张表（默认表名）：

| 表名 | 说明 |
|:--|:--|
| `auth_roles` | 角色（含 `parent_id`、`is_inherit`、`max_members`、`mutex`） |
| `auth_permissions` | 权限规则 |
| `auth_role_permission` | 角色-权限关联 |
| `auth_user_role` | 用户-角色多态关联（`expired_at`、`data_scope`） |
| `auth_login_attempts` | 登录失败计数/锁定记录 |
| `auth_devices` | 用户设备与信任记录 |
| `auth_security_events` | 登录安全事件日志 |
| `auth_totp_configs` | TOTP/2FA 配置（含备份码、恢复码、首选 2FA 通道） |
| `auth_ip_lists` | IP 黑白名单 |
| `auth_audit_log` | RBAC 权限操作审计日志 |

> 数据表名由模型固定；登录失败计数表可通过 `wise-auth.login.tables.failed_attempts` 覆盖（需与迁移表名一致）。

### 发布配置与静态资源

`extra.think.publish` 将包内 `public/` 发布到 `public/statics/plugins/wise-auth/`（含 6 个后台页面 ESM 模块）。后台安全页面通过 `ViewScope` 引用包内 `view/` 模板。

---

## 配置说明

完整配置位于 `config/wise-auth.php`，包默认配置会在启动时与宿主配置深合并（宿主只写覆盖项即可）。以下为主要配置分区：

### RBAC 主配置

| 配置项 | 默认值 | 说明 |
|:--|:--|:--|
| `default_user_model` | `\app\admin\model\Admin::class` | 默认用户模型（需使用 `HasRoles`） |
| `user_models` | `[]` | 多用户类型映射（key = `auth_user_role.user_type`） |
| `super_role` | `super_admin` | 超级管理员角色 slug（null 禁用） |
| `super_admin_ids` | `[]` | 超级管理员用户 ID 列表（建议硬编码） |
| `cache_enabled` | `true` | 是否启用权限缓存 |
| `cache_store` | `wise_auth` | 包专属缓存 store（自动注册到 `cache.stores`；可填宿主已有 store 或 null 复用默认） |
| `cache_store_config` | `null` | 专属 store 驱动参数；null 时按宿主默认 store 推导（File→独立目录，其它→`wise_auth_` 前缀） |
| `cache_ttl` | `3600` | 权限缓存 TTL（秒，null 永久） |
| `cache_prefix` | `wsauth:` | 缓存键前缀 |
| `audit_enabled` | `true` | 是否写 `auth_audit_log` |
| `permission_sources` | `['database']` | 权限来源：database / attribute / config |
| `attribute_dirs` | `[]` | `#[AuthPermission]` 扫描目录 |
| `permissions` | `[]` | 配置驱动的权限定义 |
| `default_mode` | `whitelist` | 未匹配权限时的默认策略（whitelist 拒绝 / blacklist 允许） |
| `whitelist_routes` | `[]` | 完全跳过鉴权的路由（支持 `*`） |
| `authenticated_routes` | `[]` | 仅跳过权限节点匹配、仍需登录的路由 |
| `blacklist_routes` | `[]` | 必须鉴权的路由 |
| `unauthorized_action` / `not_logged_in_action` / `forbidden_action` | `auto` / `null` / `null` | 未授权处理动作（json/redirect/exception/custom/auto 或按请求类型数组） |
| `middleware_check_type` | `or` | 多权限检查 and/or |
| `middleware_auth_check` | `true` | 是否检查登录 |
| `middleware_permission_version_check` | `true` | 角色变更后是否按版本号要求重新鉴权 |
| `middleware_trust_auth_user_id` | `false` | 是否信任上游注入的 `auth_user_id`（需同时设置 `_rbac_trusted`） |
| `user_resolver` | `null` | 自定义用户解析闭包 |
| `inheritance_enabled` / `inheritance_max_depth` / `cycle_check_enabled` | `true` / `10` / `true` | 角色继承与循环检测 |
| `constraint_checker` | `null` | 自定义约束检查器（类名/闭包，与内置约束叠加执行） |
| `constraints` | `[]` | 内置约束：`mutual_exclusion`、`cardinality`、`prerequisite`、`max_role_depth`、`max_children` |
| `data_policy` | `null` | 数据权限策略（见「数据权限」） |

### 登录安全配置（`login` 段）

| 配置分区 | 关键项（默认） | 说明 |
|:--|:--|:--|
| `captcha` | `enabled=true`, `driver=gd` | 验证码全局开关、驱动（gd/geetest/tencent/hcaptcha）、字符/尺寸/字体/有效期、生成限流（`rate_limit`） |
| `failed_attempts` | `store=database`, `max_attempts=5`, `lockout_minutes=15`, `scope=ip_username` | 失败锁定存储与策略；`progressive_lockout` 渐进式锁定时长 |
| `ip_list` | `mode=blacklist`, `provider=config`, `trust_proxy_header=true`, `trusted_proxies=[]` | IP 黑白名单；非空 `trusted_proxies` 时才采信 `X-Forwarded-For`（从右向左解析） |
| `two_factor` | `enabled=true`, `challenge_url=/admin/auth/2fa/challenge`, `success_redirect=/admin/index` | TOTP 参数、备份码速率限制、`channels.email` / `channels.sms`（默认关闭）、`recovery` |
| `device_management` | `fingerprint_salt`（env `WISE_LOGIN_FINGERPRINT_SALT`）, `trust_duration_days=30`, `remember_device_enabled=true` | 设备指纹/信任/记住设备 Cookie |
| `anomaly_detection` | `enabled=true` + 四类规则 | 异常登录检测 |
| `middleware` | `login_guard.enabled=true`, `require_captcha_after_failures=1`, `origin_check.enabled=true` | 登录守卫开关、验证码阈值、同源校验 |
| `web` | `enable=true`, 分组 `captcha` / `admin_security` | 路由开关/中间件配置 |
| `route` | `auto_register=true`, `prefix=wise/captcha` | 兼容旧版路由开关与验证码前缀 |
| `login_result` | `enabled=true`, `actions.*=true` | 登录结果后置记录（失败计数/事件/设备/异常检测） |
| `site_domain` | `''` | 安全通知邮件站点标识（留空取请求 Host） |
| `events` | `log_to_database=true`, `log_to_file=true`, `log_channel=file` | 安全事件落库/落文件与通知邮件监听配置 |
| `csrf` | `enabled=true`, `header_name=X-CSRF-Token`, `field_name=_csrf_token` | 包内登录/2FA CSRF 校验（独立于全局 CSRF） |
| `circuit` | `store=redis`, `failure_threshold=3`, `timeout=30` | 验证码服务断路器 |
| `tables` | `failed_attempts=auth_login_attempts` | 失败计数表名覆盖 |

> 登录安全配置全部带有字段注释，新增/调整配置请以 `config/wise-auth.php` 为准。

---

## RBAC 权限系统

### 用户模型接入

```php
<?php
namespace app\admin\model;

use think\Model;
use wise\auth\traits\HasRoles;
use wise\auth\contract\UserContract;

class Admin extends Model implements UserContract
{
    use HasRoles;
}
```

`HasRoles` 提供：`getAuthUserType()`、`getAuthIdentifier()`、`roles()`、`getRoles()`、`hasRole($roles, $requireAll)`、`assignRole($roleIds, $expiredAt = null)`、`removeRole($roleIds)`、`syncRoles($roleIds, $expiredAt = null)`、`can($permission)`、`hasPermission($permissions, $requireAll)`、`getAllPermissions()`、`isSuperAdmin()`、`refreshPermissions()`、`forgetPermissions()`。

- `getRoles()` / `hasRole()` 仅返回/匹配未过期且启用的角色。
- `bootHasRoles()` 有意不自动注册 `saved`/`deleted` 事件（避免用户资料更新频繁触发权限版本递增）；角色分配/移除/同步方法与角色权限变更方法会显式清缓存并触发事件。
- `syncRoles()` 在事务内执行：先校验全部 roleId/slug 可解析，再替换关联并按最终角色集合执行 RBAC2 约束检查；失败回滚，成功后触发移除/分配/同步事件并写审计日志。

### 权限检查

```php
use wise\auth\facade\Rbac;

Rbac::check($adminId, 'admin', 'admin.user.list');
Rbac::checkAny($adminId, 'admin', ['admin.user.edit', 'admin.user.delete']);
Rbac::checkAll($adminId, 'admin', ['admin.user.edit', 'admin.user.delete']);
Rbac::isSuperAdmin($adminId, 'admin');
$permissions = Rbac::getUserPermissions($adminId, 'admin');
$permissions = Rbac::matchRouteToPermissions('/admin/admins/index', 'GET');
```

```php
$admin = Admin::find(1);
$admin->can('admin.user.edit');
$admin->hasPermission(['admin.user.edit', 'admin.user.delete']);
$admin->hasPermission(['admin.user.edit', 'admin.user.delete'], true);
```

### 角色管理

```php
use wise\auth\model\Role;

$role = Role::create([
    'name'        => '编辑员',
    'slug'        => 'editor',
    'description' => '内容编辑角色',
    'parent_id'   => 0,
    'is_inherit'  => 1,
    'sort'        => 10,
    'status'      => 1,
    'max_members' => 0,
    'mutex'       => [],
]);

$role->grantPermission([1, 2]);   // 自动触发缓存清理、RoleChanged 事件与审计
$role->revokePermission(2);
$role->syncPermissions([1, 3, 5]); // 自动补全父权限节点

$roleTree = Rbac::getRoleTree();
if (Role::hasCycle($parentId, $roleId)) {
    // 检测到循环继承
}
```

`RbacManager` 还提供 `createRole()` / `updateRole()` / `deleteRole()` / `restoreRoles()` / `toggleRoleStatus()` 等统一入口；角色变更会自动清理受影响角色（含继承链子角色）用户的权限缓存并递增权限版本。

### 中间件集成

```php
// route/admin.php
Route::group('admin', function () {
    Route::get('dashboard', 'admin.Index/index');
})->middleware(\wise\auth\middleware\RbacMiddleware::class);

// 按路由指定权限
Route::get('dangerous', 'admin.Tools/clean')
    ->middleware(\wise\auth\middleware\RbacMiddleware::class . ':admin.tools.clean');
```

- 用户解析优先级：`user_resolver` 闭包 → `auth_id('admin')` / Session `admin_id` → 可信 `auth_user_id`（默认关闭）。
- 白名单命中跳过鉴权；`authenticated_routes` 仅跳过权限节点但仍要求登录；`default_mode=whitelist` 下未匹配权限节点默认拒绝。
- 角色变更后 `middleware_permission_version_check` 通过权限版本号要求重新鉴权。

### 超级管理员

- `super_admin_ids`：全局生效，不受 `user_type` 影响，建议硬编码。
- `super_role`：拥有指定 slug 角色的用户（按 `user_type` 多态关联、排除过期角色）自动拥有全部权限。

### 角色继承（RBAC1）

`parent_id` + `is_inherit` 建立继承关系；仅启用且未删除的角色参与权限计算与继承链。`inheritance_max_depth` 限制继承深度（null/0 无限）；保存角色前可用 `Role::hasCycle()` 检测循环。

### 约束检查（RBAC2）

两种配置方式可同时使用（叠加执行；自定义 `constraint_checker` 返回 true 后仍会继续执行内置约束）：

1. **角色字段**：`auth_roles.mutex`（互斥角色 slug 数组）与 `auth_roles.max_members`（最大成员数，0=不限）。
2. **配置规则**（`config/wise-auth.php`）：

```php
'constraints' => [
    'mutual_exclusion' => [
        ['admin', 'auditor'],
        ['finance', 'cashier'],
    ],
    'cardinality' => [
        'super_admin' => 3,
        'finance'     => 5,
    ],
    'prerequisite' => [
        'super_admin' => ['admin'],
    ],
    'max_role_depth' => 5,
    'max_children'   => 10,
],
```

自定义检查器实现 `\wise\auth\contract\ConstraintCheckerInterface`（`checkBeforeAssignRole` / `checkBeforeGrantPermission` / `checkBeforeSaveRole`），或配置闭包 `function(string $event, array $context): bool`。

### 数据权限

`DataScope::apply($query, $user, $permission, $userField = 'user_id')` 按用户角色的 `data_scope` 字段过滤行数据，或无 `data_scope` 时默认仅限自己的数据。

自定义策略签名（直接返回查询对象）：

```php
'data_policy' => function ($query, $user, string $permission, string $userField) {
    // 例如：仅看本部门
    return $query->where('dept_id', $user->dept_id);
},
```

`data_scope` 支持：`{"dept_ids":[1,2]}`、`{"org_id":5}`、`{"self_only":true}`、`{"custom":{"field":"value"}}`。

### 权限来源

- `database`：后台/权限管理表维护。
- `config`：`permissions` 节点，每项含 `ident`、`name`、`type`、`route`、`method`、`description`、`parent`、`sort`、`status`、`conditions`。
- `attribute`：扫描 `attribute_dirs` 下控制器类/方法上的 `#[AuthPermission]`：

```php
use wise\auth\attribute\AuthPermission;

#[AuthPermission(type: 'route', parent: 'admin.user')]
class Admins
{
    #[AuthPermission(ident: 'admin.user.list', name: '管理员列表', route: '/admin/admins/index', method: 'GET')]
    public function index() {}

    #[AuthPermission(ident: 'admin.user.delete', name: '删除管理员', type: 'custom')]
    public function delete($id) {}
}
```

类级 Attribute 提供默认值（`ident` 不参与继承）；同一方法可重复声明多条权限；未声明字段使用默认值。

### 审计日志

`audit_enabled=true` 时，角色创建/更新/删除/启停、权限创建/更新/删除、用户角色分配/移除/同步均写入 `auth_audit_log`（`action`、`entity_type`、`entity_id`、`detail` JSON、`operator_id`、`ip`、`create_time`）。

---

## 登录安全

### 验证码

- 路由（前缀默认 `wise/captcha`，可经 `login.web` 配置）：`GET create`、`GET image`、`POST verify`。
- 通用字段：`captcha_key`（或 `X-Captcha-Key`）与 `captcha_code`（或 `X-Captcha-Code`）；`create`/`image` 响应附带包内 CSRF 令牌（`_csrf_token` / `X-CSRF-Token`）。
- 第三方驱动字段约定（由 `CaptchaManager::extractCredentials()` 统一提取，可直接提交或打包为 JSON 放入 `captcha_code`）：
  - Geetest v4：`lot_number`、`captcha_output`、`pass_token`、`gen_time`
  - 腾讯云：`ticket`、`randstr`
  - hCaptcha：`h-captcha-response`（或 `hcaptcha_response`）
- GD 验证码默认驱动：`gd`，支持字符集/长度/尺寸/OFL 字体/干扰；一次性消费。
- 生成限流三层（IP/会话/全局，默认 `store=redis`，Redis 不可用时降级）；`POST verify` 走断路器（`circuit`）。
- `captcha.driver` 可选 `gd`、`geetest`、`tencent`、`hcaptcha`（或通过 `CaptchaDriverFactory::extend()` 注册自定义驱动）。

### IP 黑白名单

- `login.ip_list.mode`：`blacklist`（默认，仅黑名单）、`whitelist`（仅放行白名单）、`both`（白名单优先，其余查黑名单）。
- `provider=config` 读配置列表；`provider=database` 读 `auth_ip_lists`（缓存 `provider_cache_ttl` 秒，后台修改后自动刷新）。
- 客户端 IP 解析：仅当 `REMOTE_ADDR` 命中 `trusted_proxies` 时才采信 `X-Forwarded-For`，并按**从右向左**跳过可信代理取真实客户端 IP；`trusted_proxies=[]` 时 fail-closed 只用 `REMOTE_ADDR`。
- 后台「IP 黑白名单」页校验 IP/CIDR 合法性；`IpGuardMiddleware` 全局拦截，登录守卫管道内 `IpGuardAction` 复用同一判定。

### 登录失败锁定

- 存储：`failed_attempts.store=database`（默认，后台页面/解锁依赖该表）| `redis` | `cache`（需配置 `cache_store`，set/读取统一走同一 store）。`cache`/`redis` 存储模式下后台「登录尝试记录」页无法枚举缓存键，请使用 CLI 或 `--username`/`--ip` 解锁。
- `scope`：`ip`、`username`、`ip_username`（默认）、`device_fingerprint`、`ip_device`。
- 达到 `max_attempts` 触发锁定 `lockout_minutes` 分钟；开启 `progressive_lockout` 后按 `levels` 递增锁定时间。
- 失败计数与验证码联动：失败次数达到 `middleware.login_guard.require_captcha_after_failures`（默认 1，0=每次都要）时要求验证码，并在 Session 打标使登录页刷新后仍显示。

### 双因素认证（2FA）

- 用户模型实现 `wise\login\contract\TotpUserInterface` 并使用 `wise\login\traits\HasTotp`（配置表 `auth_totp_configs`，默认用户类型 `admin`，可覆盖 `$totpUserType` 或 `getTotpUserType()`）。
- `totp_enabled` 是账号级 2FA 总开关；可用方式：`totp`、`email`、`sms`（后两者需 `two_factor.channels.{email,sms}.enabled=true`、用户已绑定目标且通知通道已配置）。
- Web 登录闭环：
  1. 账号密码登录成功后，`TwoFactorMiddleware` 拦截未通过 2FA 的请求（AJAX 返回 401 JSON，浏览器 302 到 `login.two_factor.challenge_url`，默认 `/admin/auth/2fa/challenge`）；
  2. 挑战页（`GET /admin/auth/2fa/challenge`）提供 TOTP 二维码、通道切换、邮箱/短信发码（`POST /admin/auth/2fa/send`）、验证码/备份码输入；
  3. 校验 `POST /admin/auth/2fa/verify` 成功后调用 `TwoFactorMiddleware::markVerified()` 标记会话（绑定用户 ID），勾选「记住此设备」时签发 Cookie；失败或异常写入安全事件；
  4. 登出后可调用 `TwoFactorMiddleware::clearVerified($request)` 清除标记与记住设备 Cookie；
  5. 2FA 校验成功后按原站内访问地址回跳，无记录时跳 `login.two_factor.success_redirect`（默认 `/admin/index`）。
- 管理员自助设置（页面 `/admin/auth/2fa/settings`，个人资料页「账户安全」卡片有入口）：
  - `GET /admin/auth/2fa/settings` 自助设置页；`GET /admin/auth/2fa/status` 状态（`enabled` / `pending` / 剩余备份码数）；
  - `POST /admin/auth/2fa/setup` 生成待绑定密钥与二维码（仅未开启状态；返回密钥、`otpauth_uri`、`qr_data_uri`）；
  - `POST /admin/auth/2fa/enable` 校验动态码后启用 2FA，返回一次性明文备份码并标记当前会话已通过 2FA；
  - `POST /admin/auth/2fa/disable` / `POST /admin/auth/2fa/reset` / `POST /admin/auth/2fa/backup-codes` 需校验当前动态码或备份码，分别关闭 2FA、重置密钥重新绑定、重新生成备份码（明文备份码仅响应返回一次，库中只存哈希）；
  - 验证失败按用户维度限流（10 次 / 10 分钟）；全部 POST 端点使用包内 `CsrfTokenMiddleware`。
- 2FA 端点使用包内 `CsrfTokenMiddleware`（Session 令牌 `_csrf_token` / `X-CSRF-Token`）校验。
- 用户解析器 accessor：`wise_login_security.user_resolver`。本包在 `LoginServiceProvider::register()` 提供默认实现（`auth_id('admin')`/Session `admin_id` → `wise-auth.default_user_model`），宿主可绑定同名 accessor 覆盖；若绑定缺失且已有登录态，`TwoFactorMiddleware` 将 fail-closed 拒绝放行（未登录请求放行）。
- `TotpManager`：RFC 6238，支持 sha1/sha256/sha512、可配 issuer/digits/period/secret_length；`verify()` 带时间步重放保护（Redis 下 `SET NX EX` 原子占用，非 Redis 降级为缓存占位）。
- 绑定二维码：`getQrDataUri()` 优先使用已安装的 `wiseadmin/wise-qrcode`，未安装时使用包内纯 PHP 生成器 `totp/QrCode`（QR Code Model 2、字节模式、纠错等级 M，GD 可用时输出 PNG，否则输出 SVG），可直接被阿里云 App「虚拟 MFA」/ Google Authenticator / Microsoft Authenticator 等标准 TOTP 验证器扫码。
- 备份码：`BackupCodeManager` 8 位一次性码（哈希存储），内置失败冷却（`backup_codes_rate_limit`）；恢复码：`RecoveryCodeManager` 16 位一次性码，验证成功即禁用 2FA 并清空密钥/备份码。
- 邮箱/短信验证码：由 `wise-notification` 的 `CodeManager` 统一管理长度/有效期/冷却/日上限/失败次数；投递目标仅从用户资料（`Notifiable` 或配置 `target_field`）解析，不接受请求参数指定。
- 当前 2FA 强制针对已启用 `totp_enabled` 的用户。

### 设备管理与记住设备

- `DeviceManager::record()` 在登录成功后记录设备指纹（UA/Accept-Language/Accept-Encoding + `fingerprint_salt` 的 sha256，不包含 IP），更新 `last_used_at`，新设备可写 `device_new` 事件；`notify_new_device` 控制事件记录。
- 设备信任：`isTrusted()` 校验 `is_trusted=1` 且未超过 `trust_expire_at`；`two_factor.skip_for_trusted_device` 与 `device_management.skip_totp_for_trusted_device` 同时开启时已信任设备跳过 TOTP。
- 记住设备 Cookie：`TwoFactorMiddleware::markRemembered()` 签发 HMAC-SHA256 令牌（绑定用户 ID + 设备指纹 + 到期时间），`remember_cookie_name` 默认 `ws_remember_2fa`，HttpOnly + SameSite=Lax，HTTPS/可信代理 TLS 下带 Secure；`TwoFactorMiddleware::clearVerified()` 清除 Cookie。
- `fingerprint_salt` 通过环境变量 `WISE_LOGIN_FINGERPRINT_SALT` 在安装时随机生成；仍为默认值或为空时，`LoginCheck` 报错且运行期记录告警。

### 登录异常检测

`LoginAnomalyDetector::detect($userId, $username, $ip, $ua, $fingerprint)` 返回 `AnomalyResult[]`：

- `geo_anomaly`：窗口内不同 IP 数达到阈值；
- `new_device`：设备指纹与历史 IP 均未出现过；
- `time_anomaly`：登录时间落在配置的异常时段（支持跨日区间）；
- `frequency_anomaly`：窗口内登录次数超过阈值。

异常结果由 `AnomalyDetectAction` 写入安全事件（`anomaly_detected` / `anomaly_detect_error`）并派发事件。

### 登录 CSRF 与来源校验

- 登录端点 `/admin/login/doLogin`：全局 `VerifyCsrfToken` 的 `except` 排除 `admin/login/*`，由本包 `CsrfTokenMiddleware`（Session 令牌）与 `LoginGuardMiddleware` 管道内 `SameOriginCheckAction`（Origin/Referer/Sec-Fetch-Site）两层守护。
- 2FA 端点 `/admin/auth/2fa/*` 同理：宿主 `config/csrf.php` 的 `except` 需包含 `admin/auth/2fa/*`，包内路由挂 `CsrfTokenMiddleware`。
- 后台安全管理页面的所有状态变更路由仅接受 POST（删除同时兼容 DELETE），只读页面/列表使用 GET；请勿通过 GET 调用写操作。
- 登录守卫管道顺序：同源校验 → IP 名单 → 失败锁定 → 验证码 → 插件通过 `LoginRegistry::registerGuard()` 注册的守卫。
- 登录结果管道顺序：失败记录 → 成功清理/记录 → 设备记录 → 异常检测 → 插件通过 `LoginRegistry::registerResultAction()` 注册的处理；结果动作通过 `login_result.actions` 开关控制。

### 后台安全管理页面

路由（admin 应用内，相对 URL；菜单由 `LoginMenuProvider` 声明，经 `menu:sync` 派生权限节点）：

| 页面 | 路由前缀 | 权限节点（菜单路径派生） |
|:--|:--|:--|
| 登录尝试记录 | `/admin/auth/login/attempt/*` | `admin.auth.login.attempt.*` |
| 安全设备管理 | `/admin/auth/login/device/*` | `admin.auth.login.device.*` |
| 安全事件日志 | `/admin/auth/login/event/*` | `admin.auth.login.event.*` |
| IP 黑白名单 | `/admin/auth/login/ip-list/*` | `admin.auth.login.ip-list.*` |
| TOTP 配置 | `/admin/auth/login/totp/*` | `admin.auth.login.totp.*` |

- 「TOTP 配置」的强制关闭/重置密钥仅超级管理员可执行；其他破坏性操作记录安全事件审计。
- 控制器继承宿主的 `\app\admin\controller\BaseController`，使用 `ViewScope('wise-auth')` 解析包内视图；宿主未提供该基类时后台页面路由跳过注册（核心服务不受影响）。
- 菜单权限由宿主 `MenuPermissionBridge` 按路径派生；新增/调整路由时请同步 `LoginMenuProvider` 按钮路径。

---

## 事件与日志

### RBAC 事件

| 事件 | 触发时机 | 携带数据 |
|:--|:--|:--|
| `RoleChanged`（对象事件） | 角色创建/更新/删除、启停、角色权限变更 | `action`、`roleId`、`data` |
| `PermissionChanged`（对象事件） | 权限创建/更新/删除 | `action`、`permissionId`、`data` |
| `RbacRoleAssigning` / `RbacRoleAssigned` | 角色分配前/后（含同步新增部分） | `user_id`、`user_type`、`role_ids`、`expired_at` |
| `RbacRoleRemoving` / `RbacRoleRemoved` | 角色移除前/后（含同步移除部分） | `user_id`、`user_type`、`role_ids` |
| `RbacRoleSynced` | 角色同步后 | `user_id`、`user_type`、`role_ids`、`expired_at` |

订阅者 `AuthEventSubscriber` 负责清理缓存、递增权限版本并写 `auth_audit_log`；业务可在 `app/event.php` 继续监听上述事件。

### 登录安全事件

`EventLogger::log($type, $data, $request, $username)` 写 `auth_security_events`、文件日志（`events.log_channel`，默认 `file`，可用包专属 `wise_login_security`）并派发 `wise\login\event\LoginEvent` 对象事件。内置监听器：`NewDeviceMailListener`（`device_new`）、`LockedAccountMailListener`（`account_locked`），均可配置开关与邮箱字段；未安装 `wise-notification` 时降级 PHP `mail()`。

常见事件类型：`login_failure`、`login_success`、`account_locked`、`account_unlocked`、`ip_blacklisted`、`captcha_failed`、`totp_verified`、`totp_failed`、`device_trusted`、`device_untrusted`、`device_new`、`device_revoked`、`device_renamed`、`anomaly_detected`、`anomaly_detect_error`。

---

## 命令行工具

| 命令 | 说明 |
|:--|:--|
| `php think wise:auth:import --from=config\|attribute\|json [--dir=...] [--file=...]` | 从配置/Attribute/JSON 导入权限并清权限缓存 |
| `php think wise:auth:clear [--user=ID] [--type=admin]` | 清除全部或指定用户权限缓存 |
| `php think admin:modify [id] [--password \| --username=新用户名] [--new-password=...]` | 修改超级管理员密码/用户名（CLI，非交互需 `-n` + 显式参数） |
| `php think wise:login:unlock --username=用户 [--ip=IP] \| --all` | 解锁指定用户/IP 或全部锁定（cache 模式下 `--all` 无法枚举键，请用 `--username --ip`） |
| `php think admin:clearfailures [id] [--username=用户] [--all]` | 按管理员 ID/用户名或全量清除失败计数与锁定 |
| `php think wise:login:recovery --user-id=ID [--type=admin] [--reset] \| --list` | 查看/重置指定用户的 2FA 配置（CLI） |
| `php think wise:login:test --ip=... --cidr=... --totp=... --code=...` | 自检 Base32、CIDR、TOTP |

---

## 数据库表结构

### RBAC 表

- `auth_roles`：`id`、`name`、`slug`(unique)、`description`、`parent_id`、`path`、`level`、`is_inherit`、`sort`、`status`、`extend`、`max_members`、`mutex`、`create_time`、`update_time`、`delete_time`（软删除）
- `auth_permissions`：`id`、`ident`(unique)、`name`、`description`、`type`、`route`、`method`、`parent_id`、`path`、`level`、`plugin`、`source`、`conditions`(json)、`sort`、`status`、`extend`、`create_time`、`update_time`、`delete_time`
- `auth_role_permission`：`role_id`、`permission_id`（联合主键）
- `auth_user_role`：`id`、`user_type`、`user_id`、`role_id`、`data_scope`(json,nullable)、`expired_at`(datetime,nullable)、`create_time`、`update_time`；唯一索引 `(user_type,user_id,role_id)`
- `auth_audit_log`：`id`、`action`、`entity_type`、`entity_id`、`detail`(text,nullable)、`operator_id`、`ip`、`create_time`；索引 `(entity_type,entity_id)`、`create_time`、`operator_id`

### 登录安全表

- `auth_login_attempts`：`id`、`cache_key`(unique)、`attempts`、`expire_at`(bigint unix)、`create_time`、`update_time`
- `auth_devices`：`id`、`user_id`、`device_fingerprint`、`device_name`、`ip`、`user_agent`、`last_used_at`(bigint)、`is_trusted`、`trusted_at`、`trust_expire_at`、`create_time`、`update_time`；唯一索引 `(user_id,device_fingerprint)`
- `auth_security_events`：`id`、`event_type`、`username`、`ip`、`user_agent`、`details`(text JSON)、`create_time`
- `auth_totp_configs`：`id`、`user_type`、`user_id`、`totp_secret`、`totp_backup_codes`(text)、`totp_recovery_codes`(text)、`totp_enabled`、`two_factor_channel`(默认 `totp`)、`create_time`、`update_time`、`delete_time`；唯一索引 `(user_type,user_id)`
- `auth_ip_lists`：`id`、`cidr`、`type`(whitelist/blacklist)、`remark`、`status`、`create_time`、`update_time`；唯一索引 `(cidr,type)`

---

## 目录结构

```text
wise-auth/
├── composer.json
├── config/wise-auth.php
├── database/migrations/            # 11 个迁移（10 张表 + 1 个新增列）
├── public/js/                      # 6 个后台页面 ESM 模块
├── resources/fonts/                # OFL 验证码字体
├── view/admin/                     # 后台页面模板（login_2fa / login_attempt / login_device / login_event / login_ip_list / login_totp）
├── tests/
└── src/
    ├── auth/
    │   ├── AuthServiceProvider.php
    │   ├── attribute/AuthPermission.php
    │   ├── command/{AdminModify,ClearCache,ImportPermissions}.php
    │   ├── contract/{ConstraintCheckerInterface,UserContract}.php
    │   ├── event/{PermissionChanged,RoleChanged}.php
    │   ├── exception/{ConstraintViolationException,ErrorCode,UnauthorizedException}.php
    │   ├── facade/{Perm,Rbac}.php
    │   ├── middleware/RbacMiddleware.php
    │   ├── model/{AuthAuditLog,Permission,Role,UserRole}.php
    │   ├── service/{ConstraintEngine,DataScope,PermissionRegistrar,PermissionService,RbacManager}.php
    │   ├── subscribe/AuthEventSubscriber.php
    │   └── traits/{AdminCommandTrait,CacheKeyHelper,HasRoles}.php
    └── login/
        ├── LoginPipeline.php / LoginRegistry.php / LoginServiceProvider.php / RouteRegistrar.php
        ├── action/               # 同源/IP/锁定/验证码守卫与失败/成功/设备/异常检测结果动作
        ├── captcha/              # CaptchaManager、Policy、GD/Geetest/Tencent/hCaptcha 驱动
        ├── command/{ClearLoginFailures,Recovery,SecurityTest,Unlock}.php
        ├── config/LoginCheck.php
        ├── contract/ / controller/ / detector/ / device/ / event/
        ├── exception/ / facade/ / ip/ / listener/ / lock/ / menu/ / middleware/
        ├── model/{FailedAttempt,IpList,SecurityEvent,TotpConfig,UserDevice}.php
        ├── totp/{Base32,BackupCodeManager,QrCode,RecoveryCodeManager,TotpManager}.php
        ├── traits/HasTotp.php
        └── twofactor/            # TwoFactorService、通道注册表、邮箱/短信驱动
```

---

## 最佳实践

1. **权限标识命名**：`模块.控制器.操作`（如 `admin.user.list`）；路由权限 `route` 从 `/` 开头的菜单/动作路径登记。
2. **缓存策略**：生产使用默认专属 store `wise_auth`（可指定 Redis 驱动）；权限变更后通过事件/`clearAllCache()` 清理；必要时手动 `php think wise:auth:clear`。
3. **角色分配**：优先使用 `assignRole()` / `removeRole()` / `syncRoles()` 或 `RbacManager` 服务方法，以确保约束检查、事件与审计完整。
4. **2FA**：启用 `HasTotp` 后确保 `wise_login_security.user_resolver` 可用（本包默认已绑定；宿主可覆盖），并确保 `/admin/auth/2fa/*` 位于宿主 CSRF `except`（默认配置已含）；使用 HTTPS 与随机 `WISE_LOGIN_FINGERPRINT_SALT`。
5. **反代部署**：`trusted_proxies` 只填写自有代理网段，列表为空时不信任 `X-Forwarded-For`；`auth_ip_lists`/锁定/日志统一使用解析后的真实客户端 IP。
6. **存储选择**：默认 `failed_attempts.store=database` 与后台登录尝试记录页一致；切到 cache/redis 时使用 CLI 或精确 `--username --ip` 解锁。
7. **多用户类型**：配置 `user_models` 并把用户模型 `getAuthUserType()` 与配置 key 对齐；`morphMap` 由 `AuthServiceProvider` 自动注册。

## 依赖关系

- 必需：`php >= 8.1`、`topthink/framework ^8.0`、`topthink/think-orm ^3.0`、`wiseadmin/wise-support 1.0.*`
- 可选：见「环境要求与可选依赖」
- 与 `wise-jwt` 配合可实现 JWT 用户解析器（在宿主绑定 `user_resolver` 或上游中间件注入可信 `auth_user_id`）

## 许可证

Apache-2.0 License. 详见 [LICENSE](LICENSE) 文件。
