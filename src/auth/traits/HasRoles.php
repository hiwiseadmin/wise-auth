<?php
/**
 * 用户角色关联 Trait
 *
 * 使用此 Trait 的模型将获得完整的 RBAC 权限判断能力。
 * 支持多态关联，适用于不同用户类型（admin, member 等）。
 *
 * 使用方式：
 * ```php
 * class Admin extends Model
 * {
 *     use \wise\auth\traits\HasRoles;
 * }
 * ```
 */
namespace wise\auth\traits;

use think\facade\Db;
use think\facade\Event;
use wise\auth\model\Role;
use wise\auth\model\UserRole;
use wise\auth\service\RbacManager;

trait HasRoles
{
    /**
     * 获取当前模型的 user_type 标识
     * 子类可覆盖此方法以返回自定义类型。
     *
     * 权威口径：配置 wise-auth.user_models 的 key（如 'admin'、'member'）。
     * 这与 auth_user_role.user_type 字段的实际存储值一致（由 morphMap 保证：
     * MorphToMany 写入时会把模型 FQCN 经 morphMap 转成配置 key）。
     *
     * @return string
     */
    public function getAuthUserType(): string
    {
        $class = get_class($this);

        $userModels = (array) config('wise-auth.user_models', []);
        foreach ($userModels as $type => $modelClass) {
            if (is_string($modelClass) && ltrim($modelClass, '\\') === ltrim($class, '\\')) {
                return (string) $type;
            }
        }

        $parts = explode('\\', $class);
        return strtolower((string) array_pop($parts));
    }

    /**
     * 需要在模型中自定义用户唯一标识
     */
    
    /**
     * 获取用户唯一标识
     *
     * @return int|string
     */
    public function getAuthIdentifier(): int|string
    {
        return $this->getKey();
    }


    /**
     * 角色关联（多对多，多态）
     *
     * @return \think\model\relation\MorphToMany
     */
    public function roles()
    {
        $pivotTable = 'auth_user_role';
        return $this->morphToMany(
            Role::class,
            $pivotTable,
            'user',
            'role_id'
        );
    }


    /**
     * 获取当前用户有效角色（未过期且启用）
     *
     * @return \think\Collection
     */
    public function getRoles()
    {
        $now = date('Y-m-d H:i:s');
        $roleIds = UserRole::where('user_id', $this->getAuthIdentifier())
            ->where('user_type', $this->getAuthUserType())
            ->where(function ($query) use ($now) {
                $query->whereNull('expired_at')
                    ->whereOr('expired_at', '>', $now);
            })
            ->column('role_id');

        if (empty($roleIds)) {
            return Role::whereIn('id', [0])->select();
        }

        return Role::whereIn('id', $roleIds)
            ->where('status', 1)
            ->select();
    }

    /**
     * 检查是否拥有指定角色
     *
     * @param string|array $roles      角色 slug 或 slug 数组
     * @param bool         $requireAll 是否必须全部拥有
     * @return bool
     */
    public function hasRole(string|array $roles, bool $requireAll = false): bool
    {
        if (is_string($roles)) {
            $roles = [$roles];
        }

        $userId   = $this->getAuthIdentifier();
        $userType = $this->getAuthUserType();
        $now      = date('Y-m-d H:i:s');

        $roleIds = UserRole::where('user_id', $userId)
            ->where('user_type', $userType)
            ->where(function ($query) use ($now) {
                $query->whereNull('expired_at')
                    ->whereOr('expired_at', '>', $now);
            })
            ->column('role_id');

        if (empty($roleIds)) {
            return false;
        }

        $userRoles = Role::whereIn('id', $roleIds)
            ->where('status', 1)
            ->column('slug');

        if (empty($userRoles)) {
            return false;
        }

        if ($requireAll) {
            return empty(array_diff($roles, $userRoles));
        }

        return !empty(array_intersect($roles, $userRoles));
    }

    /**
     * 将角色 slug 或 ID 统一转换为数字 ID 数组
     *
     * @param array      $roleIds    角色 slug 或 ID 的混合数组
     * @param array|null $unresolved 无法解析的 slug 列表（按引用返回）
     * @return array 角色数字 ID 数组
     */
    private function resolveRoleIds(array $roleIds, ?array &$unresolved = null): array
    {
        $unresolved = [];
        $numericIds = [];
        $slugs = [];

        foreach ($roleIds as $id) {
            if (is_numeric($id)) {
                $numericIds[] = (int) $id;
            } elseif (is_string($id) && trim($id) !== '') {
                $slugs[] = trim($id);
            } else {
                $unresolved[] = $id;
            }
        }

        $slugIds = [];
        if (!empty($slugs)) {
            $roles = Role::whereIn('slug', $slugs)->column('id', 'slug');
            foreach ($slugs as $slug) {
                if (isset($roles[$slug])) {
                    $slugIds[] = (int) $roles[$slug];
                } else {
                    $unresolved[] = $slug;
                }
            }
        }

        return array_values(array_unique(array_merge($numericIds, $slugIds)));
    }

    /**
     * 分配角色
     *
     * @param int|string|array $roleIds   角色ID或slug，支持数组
     * @param int|null         $expiredAt 过期时间戳（null 表示永不过期）
     * @return bool
     */
    public function assignRole($roleIds, ?int $expiredAt = null): bool
    {
        $roleIds = is_array($roleIds) ? $roleIds : [$roleIds];
        $ids = $this->resolveRoleIds($roleIds);
        $userId = $this->getAuthIdentifier();
        $userType = $this->getAuthUserType();

        if (empty($ids)) {
            return false;
        }

        $manager = app(RbacManager::class);
        foreach ($ids as $roleId) {
            if (!$manager->checkConstraint('beforeAssignRole', $userId, $userType, $roleId)) {
                return false;
            }
        }

        Event::trigger('RbacRoleAssigning', [
            'user_id'   => $userId,
            'user_type' => $userType,
            'role_ids'  => $ids,
            'expired_at' => $expiredAt,
        ]);

        $pivotData = [];
        if ($expiredAt !== null) {
            $pivotData['expired_at'] = date('Y-m-d H:i:s', $expiredAt);
        }

        $this->roles()->attach($ids, $pivotData);

        Event::trigger('RbacRoleAssigned', [
            'user_id'   => $userId,
            'user_type' => $userType,
            'role_ids'  => $ids,
            'expired_at' => $expiredAt,
        ]);

        $manager->clearUserCache($userId, $userType);

        return true;
    }

    /**
     * 移除角色
     *
     * @param int|string|array $roleIds
     * @return bool
     */
    public function removeRole($roleIds): bool
    {
        $roleIds = is_array($roleIds) ? $roleIds : [$roleIds];
        $ids = $this->resolveRoleIds($roleIds);
        $userId = $this->getAuthIdentifier();
        $userType = $this->getAuthUserType();

        Event::trigger('RbacRoleRemoving', [
            'user_id'   => $userId,
            'user_type' => $userType,
            'role_ids'  => $ids,
        ]);

        $this->roles()->detach($ids);

        Event::trigger('RbacRoleRemoved', [
            'user_id'   => $userId,
            'user_type' => $userType,
            'role_ids'  => $ids,
        ]);

        $manager = app(RbacManager::class);
        $manager->clearUserCache($userId, $userType);

        return true;
    }

    /**
     * 同步角色（先移除后分配）
     *
     * @param array    $roleIds   角色ID或slug数组
     * @param int|null $expiredAt 统一过期时间戳（null 表示永不过期），
     *                           注意：syncRoles 对所有角色使用相同的过期时间
     * @return bool
     */
    public function syncRoles(array $roleIds, ?int $expiredAt = null): bool
    {
        $userId   = $this->getAuthIdentifier();
        $userType = $this->getAuthUserType();

        $unresolved = [];
        $ids = $this->resolveRoleIds($roleIds, $unresolved);
        if (!empty($unresolved)) {
            return false;
        }
        $ids = array_values(array_unique(array_map('intval', $ids)));

        $oldIds = UserRole::where('user_id', $userId)
            ->where('user_type', $userType)
            ->column('role_id');
        $oldIds = array_values(array_unique(array_map('intval', $oldIds)));
        $removedIds = array_values(array_diff($oldIds, $ids));
        $addedIds   = array_values(array_diff($ids, $oldIds));

        $pivotData = [];
        if ($expiredAt !== null) {
            $pivotData['expired_at'] = date('Y-m-d H:i:s', $expiredAt);
        }

        $manager = app(RbacManager::class);

        Db::startTrans();
        try {
            $this->roles()->detach();
            if (!empty($ids)) {
                $this->roles()->attach($ids, $pivotData);

                foreach ($ids as $roleId) {
                    if (!$manager->checkConstraint('beforeAssignRole', $userId, $userType, $roleId)) {
                        Db::rollback();
                        return false;
                    }
                }
            }
            Db::commit();
        } catch (\Throwable $e) {
            Db::rollback();
            throw $e;
        }

        if (!empty($removedIds)) {
            Event::trigger('RbacRoleRemoving', [
                'user_id'   => $userId,
                'user_type' => $userType,
                'role_ids'  => $removedIds,
            ]);
            Event::trigger('RbacRoleRemoved', [
                'user_id'   => $userId,
                'user_type' => $userType,
                'role_ids'  => $removedIds,
            ]);
        }

        if (!empty($addedIds)) {
            Event::trigger('RbacRoleAssigning', [
                'user_id'    => $userId,
                'user_type'  => $userType,
                'role_ids'   => $addedIds,
                'expired_at' => $expiredAt,
            ]);
            Event::trigger('RbacRoleAssigned', [
                'user_id'    => $userId,
                'user_type'  => $userType,
                'role_ids'   => $addedIds,
                'expired_at' => $expiredAt,
            ]);
        }

        $manager->clearUserCache($userId, $userType);

        Event::trigger('RbacRoleSynced', [
            'user_id'    => $userId,
            'user_type'  => $userType,
            'role_ids'   => $ids,
            'expired_at' => $expiredAt,
        ]);

        return true;
    }


    /**
     * 检查是否拥有指定权限（单个）
     *
     * @param string $permission 权限标识
     * @return bool
     */
    public function can(string $permission): bool
    {
        return $this->hasPermission($permission);
    }

    /**
     * 检查是否拥有指定权限
     *
     * @param string|array $permissions 权限标识或标识数组
     * @param bool         $requireAll 是否必须全部拥有
     * @return bool
     */
    public function hasPermission(string|array $permissions, bool $requireAll = false): bool
    {
        if ($this->isSuperAdmin()) {
            return true;
        }

        if (is_string($permissions)) {
            $permissions = [$permissions];
        }

        if (empty($permissions)) {
            return true;
        }

        $manager = app(RbacManager::class);
        $userId  = $this->getAuthIdentifier();
        $userType = $this->getAuthUserType();

        return $requireAll
            ? $manager->checkAll($userId, $userType, $permissions)
            : $manager->checkAny($userId, $userType, $permissions);
    }

    /**
     * 获取用户所有权限标识
     *
     * @return array
     */
    public function getAllPermissions(): array
    {
        if ($this->isSuperAdmin()) {
            return ['*'];
        }

        $manager = app(RbacManager::class);
        return $manager->getUserPermissions($this->getAuthIdentifier(), $this->getAuthUserType());
    }

    /**
     * 是否为超级管理员
     *
     * 委托给 RbacManager，统一从 PHP 配置文件直接读取 super_admin_ids，
     * 绕过可变的 config() 系统，防止运行时篡改。
     *
     * @return bool
     */
    public function isSuperAdmin(): bool
    {
        $manager = app(RbacManager::class);
        return $manager->isSuperAdmin($this->getAuthIdentifier(), $this->getAuthUserType());
    }


    /**
     * 强制刷新用户权限缓存（实现 UserContract）
     *
     * @return array
     */
    public function refreshPermissions(): array
    {
        $manager = app(RbacManager::class);
        $userId   = $this->getAuthIdentifier();
        $userType = $this->getAuthUserType();
        $manager->clearUserCache($userId, $userType);
        return $manager->getUserPermissions($userId, $userType);
    }

    /**
     * 清除用户权限缓存（实现 UserContract）
     */
    public function forgetPermissions(): void
    {
        $manager = app(RbacManager::class);
        $manager->clearUserCache($this->getAuthIdentifier(), $this->getAuthUserType());
    }

    /**
     * 模型事件钩子
     *
     * 有意不在此注册 saved/deleted 自动清缓存：用户资料保存（如每次登录更新
     * last_login_time）会递增权限版本并导致会话被强制失效。角色分配/移除/同步
     * 已在各自方法中显式清除缓存，需要额外联动时请在用户模型中自行监听。
     */
    public static function bootHasRoles(): void
    {
    }
}
