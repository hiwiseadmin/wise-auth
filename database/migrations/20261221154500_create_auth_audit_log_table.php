<?php
declare(strict_types=1);

use think\migration\Migrator;
use think\migration\db\Column;

/**
 * 创建权限操作审计日志表
 *
 * 由 AuthEventSubscriber 在角色/权限/角色分配变更时写入。
 */
class CreateAuthAuditLogTable extends Migrator
{
    protected function getTable(): string
    {
        return 'auth_audit_log';
    }

    public function up(): void
    {
        $table = $this->table($this->getTable(), [
            'engine'    => 'InnoDB',
            'comment'   => 'RBAC 权限操作审计日志表',
            'collation' => 'utf8mb4_unicode_ci',
        ]);

        if ($table->exists()) {
            return;
        }

        $table->addColumn(Column::string('action', 50)->setNull(false)->setComment('操作类型'))
              ->addColumn(Column::string('entity_type', 50)->setNull(false)->setComment('实体类型：role/permission/user_role'))
              ->addColumn(Column::integer('entity_id')->setDefault(0)->setNull(false)->setComment('实体 ID'))
              ->addColumn(Column::text('detail')->setNull(true)->setComment('操作详情（JSON）'))
              ->addColumn(Column::integer('operator_id')->setDefault(0)->setNull(false)->setComment('操作者 ID'))
              ->addColumn(Column::string('ip', 45)->setDefault('')->setNull(false)->setComment('操作者 IP'))
              ->addColumn(Column::dateTime('create_time')->setNull(false)->setComment('创建时间'))
              ->addIndex(['entity_type', 'entity_id'])
              ->addIndex(['create_time'])
              ->addIndex(['operator_id'])
              ->create();
    }

    public function down(): void
    {
        $tableName = $this->getTable();

        if ($this->hasTable($tableName)) {
            $this->table($tableName)->drop()->save();
        }
    }
}
