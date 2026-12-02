-- name: ListRoles :many
SELECT * FROM roles ORDER BY builtin DESC, name;

-- name: GetRole :one
SELECT * FROM roles WHERE id = ?;

-- name: GetRoleByName :one
SELECT * FROM roles WHERE name = ?;

-- name: CreateRole :one
INSERT INTO roles (name, description, builtin, created_at)
VALUES (?, ?, 0, ?)
RETURNING *;

-- name: UpdateRoleDescription :exec
UPDATE roles SET description = ? WHERE id = ?;

-- name: DeleteRole :exec
DELETE FROM roles WHERE id = ? AND builtin = 0;

-- name: ListRolePermissions :many
SELECT permission FROM role_permissions WHERE role_id = ? ORDER BY permission;

-- name: ListAllRolePermissions :many
SELECT role_id, permission FROM role_permissions ORDER BY role_id, permission;

-- name: AddRolePermission :exec
INSERT OR IGNORE INTO role_permissions (role_id, permission) VALUES (?, ?);

-- name: ClearRolePermissions :exec
DELETE FROM role_permissions WHERE role_id = ?;

-- name: ListUserRoles :many
SELECT r.* FROM roles r
JOIN user_roles ur ON ur.role_id = r.id
WHERE ur.user_id = ?
ORDER BY r.name;

-- name: ListAllUserRoles :many
SELECT ur.user_id, r.name FROM user_roles ur
JOIN roles r ON r.id = ur.role_id
ORDER BY ur.user_id, r.name;

-- name: AssignRole :exec
INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?);

-- name: ClearUserRoles :exec
DELETE FROM user_roles WHERE user_id = ?;

-- name: ListUserPermissions :many
SELECT DISTINCT rp.permission
FROM user_roles ur
JOIN role_permissions rp ON rp.role_id = ur.role_id
WHERE ur.user_id = ?;

-- name: CountRoleMembers :one
SELECT count(*) FROM user_roles WHERE role_id = ?;
