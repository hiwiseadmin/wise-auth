<?php
/**
 * 角色模型
 *
 * 支持 RBAC1 角色继承（父子角色树形结构）。
 */
namespace wise\auth\model;

use think\Model;
use think\model\concern\SoftDelete;
use wise\support\traits\ChangeLoggable;

class Role extends Model
{
    use SoftDelete;

    use ChangeLoggable;

    /** 事件钩子由模型持有：ChangeLoggable 只提供采集方法（不声明同名钩子） */
    protected static function onAfterInsert($model): void
    {
        $model->changeLogOnInsert();
    }

    protected static function onAfterWrite($model): void
    {
        $model->changeLogOnWrite();
    }

    protected function changeLogLabel(): string
    {
        return '角色';
    }

    protected function changeLogTitleField(): string
    {
        return 'name';
    }

    /**
     * 默认时间戳字段
     *
     * @var bool
     */
    protected $autoWriteTimestamp = true;

    /**
     * 创建时间字段
     *
     * @var string
     */
    protected $createTime = 'create_time';

    /**
     * 更新时间字段
     *
     * @var string
     */
    protected $updateTime = 'update_time';

    /**
     * 软删除字段
     *
     * @var string
     */
    protected $deleteTime = 'delete_time';

    /**
     * 追加到序列化的属性
     *
     * @var array
     */
    protected $append = ['ident'];

    /**
     * 类型转换
     *
     * @var array
     */
    protected $type = [
        'is_inherit'  => 'integer',
        'status'      => 'integer',
        'level'       => 'integer',
        'sort'        => 'integer',
        'max_members' => 'integer',
        'mutex'       => 'json',
    ];

    /**
     * 只读字段
     *
     * @var array
     */
    protected $readonly = ['create_time'];

    /**
     * 表名（不含前缀，框架自动添加）
     *
     * @var string
     */
    protected $name = 'auth_roles';

    /**
     * 模型初始化
     */
    protected static function init(): void
    {
    }

    /**
     * 写入前事件：RBAC2 约束检查
     *
     * ThinkPHP 6 模型事件机制：trigger('BeforeWrite') 自动查找并调用当前类的
     * onBeforeWrite 静态方法。返回 false 可阻止写入。
     *
     * @param Role $role 当前模型实例
     * @return bool
     */
    public static function onBeforeWrite(Role $role): bool
    {
        if (config('wise-auth.constraints', []) !== []) {
            $engine = app(\wise\auth\service\ConstraintEngine::class);
            $roleData = [
                'parent_id'  => $role->parent_id,
                'level'      => $role->level,
                'slug'       => $role->slug,
            ];
            $engine->checkBuiltinConstraints('checkBeforeSaveRole', $roleData);
        }

        return true;
    }

    /**
     * ident 别名访问器（映射到 slug 字段，向后兼容旧代码）
     *
     * @param mixed $value
     * @param array $data
     * @return string
     */
    public function getIdentAttr($value, $data): string
    {
        return $data['slug'] ?? '';
    }

    /**
     * 属性写入拦截：ident 是 slug 的别名（虚拟字段，表中不存在 ident 列）
     *
     * 历史实现用 `setIdentAttr($value, &$data)`，但 think-orm 调用修改器时第二参是
     * `array_merge(...)` 的临时数组，按引用传递会抛
     * `Only variables should be passed by reference`，导致角色新增/编辑保存失败
     * （异常被控制器 catch 后只返回一句英文提示）。
     *
     * 改为在 setAttr 入口直接改名：ident → slug，既避免虚拟字段进 SQL，
     * 也保留 `$role->ident` 读取别名（见 getIdentAttr + $append）。
     *
     * @param string $name
     * @param mixed  $value
     * @param array  $data
     * @return void
     */
    public function setAttr(string $name, $value, array $data = []): void
    {
        if ($name === 'ident') {
            $name = 'slug';
        }

        parent::setAttr($name, $value, $data);
    }


    /**
     * 关联权限（多对多）
     *
     * @return \think\model\relation\BelongsToMany
     */
    public function permissions()
    {
        $pivotTable = 'auth_role_permission';
        return $this->belongsToMany(
            Permission::class,
            $pivotTable,
            'permission_id',
            'role_id'
        );
    }

    /**
     * 关联用户（多对多，多态）
     *
     * @return \think\model\relation\MorphToMany
     */
    public function users()
    {
        $pivotTable = 'auth_user_role';
        return $this->morphByMany(
            config('wise-auth.default_user_model'),
            $pivotTable,
            'user',
            'role_id'
        );
    }

    /**
     * 父角色
     *
     * @return \think\model\relation\BelongsTo
     */
    public function parent()
    {
        return $this->belongsTo(static::class, 'parent_id');
    }

    /**
     * 子角色
     *
     * @return \think\model\relation\HasMany
     */
    public function children()
    {
        return $this->hasMany(static::class, 'parent_id');
    }


    /**
     * 检查角色是否拥有指定权限（含继承，防循环引用）
     *
     * @param string $permission 权限标识
     * @param array  $visited    已访问角色ID列表（内部防循环参数）
     * @return bool
     */
    public function hasPermission(string $permission, array &$visited = []): bool
    {
        if ($this->status !== null && (int) $this->status !== 1) {
            return false;
        }

        if (in_array($this->id, $visited, true)) {
            return false;
        }
        $visited[] = $this->id;

        $direct = $this->permissions()
            ->where('ident', $permission)
            ->where('status', 1)
            ->find();
        if ($direct) {
            return true;
        }

        if ($this->is_inherit && $this->parent_id && $this->parent_id !== $this->id) {
            $parent = $this->parent()->find();
            if ($parent) {
                return $parent->hasPermission($permission, $visited);
            }
        }

        return false;
    }

    /**
     * 获取角色所有权限（含继承，防循环引用）
     *
     * @param array $visited 已访问角色ID列表（内部防循环参数）
     * @return array
     */
    public function getAllPermissions(array &$visited = []): array
    {
        if ($this->status !== null && (int) $this->status !== 1) {
            return [];
        }

        if (in_array($this->id, $visited, true)) {
            return [];
        }
        $visited[] = $this->id;

        $permissionIds = [];

        $own = $this->permissions()->where('status', 1)->column('id');
        $permissionIds = array_merge($permissionIds, $own);

        if ($this->is_inherit && $this->parent_id && $this->parent_id !== $this->id) {
            $parent = $this->parent()->find();
            if ($parent) {
                $parentPerms = $parent->getAllPermissions($visited);
                $permissionIds = array_merge($permissionIds, $parentPerms);
            }
        }

        return array_unique($permissionIds);
    }

    /**
     * 赋予权限（含 RBAC2 约束检查）
     *
     * @param int|string|array $permissionIds 权限ID或权限ID数组
     * @param bool             $emitEvent     是否触发变更事件/清理缓存（RbacManager 托管事务时传 false）
     * @return bool
     */
    public function grantPermission($permissionIds, bool $emitEvent = true): bool
    {
        $ids = is_array($permissionIds) ? $permissionIds : [$permissionIds];

        $engine = app(\wise\auth\service\ConstraintEngine::class);
        $engine->checkBuiltinConstraints('checkBeforeGrantPermission', $this->id, $ids);

        $this->permissions()->attach($ids);

        if ($emitEvent) {
            $this->notifyRolePermissionChanged();
        }

        return true;
    }

    /**
     * 撤销权限
     *
     * @param int|string|array $permissionIds 权限ID或权限ID数组
     * @param bool             $emitEvent     是否触发变更事件/清理缓存
     * @return bool
     */
    public function revokePermission($permissionIds, bool $emitEvent = true): bool
    {
        $ids = is_array($permissionIds) ? $permissionIds : [$permissionIds];
        $this->permissions()->detach($ids);

        if ($emitEvent) {
            $this->notifyRolePermissionChanged();
        }

        return true;
    }

    /**
     * 同步权限
     *
     * @param array $permissionIds
     * @param bool  $emitEvent     是否触发变更事件/清理缓存
     * @return bool
     */
    public function syncPermissions(array $permissionIds, bool $emitEvent = true): bool
    {
        $ids = $this->withAncestorPermissionIds($permissionIds);

        $this->permissions()->detach();
        if (!empty($ids)) {
            $this->permissions()->attach($ids);
        }

        if ($emitEvent) {
            $this->notifyRolePermissionChanged();
        }

        return true;
    }

    /**
     * 角色权限变更后：清理缓存并触发变更事件（审计日志由订阅者写入）
     */
    protected function notifyRolePermissionChanged(): void
    {
        try {
            app(\wise\auth\service\RbacManager::class)->clearAllCache();
        } catch (\Throwable) {
        }

        try {
            \think\facade\Event::trigger(
                new \wise\auth\event\RoleChanged('update', (int) $this->id, $this->toArray())
            );
        } catch (\Throwable) {
        }
    }

    /**
     * 补全权限的祖先节点
     *
     * 权限树中「页面」节点是「按钮/动作」节点的父节点（如
     * /admin/admin/index 是 /admin/admin/getlist 的父节点）。只勾选子节点而不勾父节点时：
     *   - 侧边栏仍会显示该页面（MenuPermissionBridge 会自动补父级菜单）；
     *   - 但直接访问页面路由时 RbacMiddleware 按路由精确匹配 → 匹配到页面节点 → 角色未持有 → 403。
     * 因此保存角色权限时向上补全祖先节点，保证「能看到菜单 = 能打开页面」。
     *
     * 只补父节点本身，不会带出兄弟节点，权限范围仍然最小。
     *
     * @param array $permissionIds
     * @return array
     */
    protected function withAncestorPermissionIds(array $permissionIds): array
    {
        $collected = array_values(array_unique(array_filter(array_map('intval', $permissionIds))));
        if ($collected === []) {
            return [];
        }

        $current = $collected;
        for ($depth = 0; $depth < 10 && $current !== []; $depth++) {
            $parentIds = Permission::whereIn('id', $current)
                ->where('parent_id', '>', 0)
                ->column('parent_id');

            $parentIds = array_values(array_unique(array_filter(array_map('intval', (array) $parentIds))));
            $newIds    = array_values(array_diff($parentIds, $collected));

            if ($newIds === []) {
                break;
            }

            $collected = array_merge($collected, $newIds);
            $current   = $newIds;
        }

        sort($collected);

        return $collected;
    }

    /**
     * 检测循环继承
     *
     * @param int $parentId 父角色ID
     * @return bool 返回 true 表示存在循环
     */
    public static function hasCycle(int $parentId, ?int $excludeId = null): bool
    {
        $visited = [];
        return static::_detectCycle($parentId, $visited, $excludeId);
    }

    /**
     * 递归检测循环
     *
     * @param int   $roleId
     * @param array $visited
     * @param int|null $excludeId
     * @return bool
     */
    private static function _detectCycle(int $roleId, array &$visited, ?int $excludeId = null): bool
    {
        if (in_array($roleId, $visited, true)) {
            return true;
        }
        if ($excludeId !== null && $roleId === $excludeId) {
            return true;
        }
        $visited[] = $roleId;

        $role = static::find($roleId);
        if (!$role || !$role->parent_id) {
            return false;
        }

        return static::_detectCycle((int) $role->parent_id, $visited, $excludeId);
    }

    /**
     * 获取所有祖先角色ID
     *
     * 优先通过 path 字段解析（避免 N+1 查询），
     * path 为空时 fallback 到逐级查询。
     *
     * @param int $roleId
     * @return array
     */
    public static function getAncestorIds(int $roleId): array
    {
        $role = static::find($roleId);
        if (!$role) {
            return [];
        }

        if (!empty($role->path)) {
            $pathIds = explode('-', trim($role->path, '-'));
            $pathIds = array_values(array_filter($pathIds, function ($id) use ($roleId) {
                return $id !== '' && (int)$id !== $roleId;
            }));
            return array_map('intval', $pathIds);
        }

        $ancestors = [];
        $visited = [(int) $roleId];
        $currentRole = $role;
        while ($currentRole && $currentRole->parent_id) {
            $parentId = (int) $currentRole->parent_id;
            if (in_array($parentId, $visited, true)) {
                break;
            }
            $visited[] = $parentId;
            $ancestors[] = $parentId;
            $currentRole = static::find($parentId);
        }
        return $ancestors;
    }
}
