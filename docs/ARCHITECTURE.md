# 架构

- `lib/store.js`：字段信封加密、规范化校验、元数据 HMAC、原子写和迁移结构；新增 `header.managed` 标记。
- `lib/index.js`：Host 插件。正常桌面路径通过 `ctx.get('credentials')` 使用宿主记录 `passwords/vault-key-v1` 自动创建/解锁保险库；提供面板 RPC、模型工具策略门、环境变量注入和审计。
- `lib/policy.js` / `lib/tools.js` / `lib/audit.js`：访问模式、工具注册、事务回滚、哈希链审计。
- `lib/crypto.js` / `lib/totp.js` / `lib/strength.js`：密码学、TOTP 与强度校验。
- `lib/client.js`：单个简化设置页。正常首屏直接显示密码列表、搜索、新增与权限入口；新增/编辑固定为网址、名称、账号、密码四行，没有任何主密码或密码生成界面。

## 数据流

```text
首次加载 → credentials.modifyRecord(passwords/vault-key-v1, random 256-bit key)
        → VaultStore.createNew(managed) → vault.json

设置面板 → Typert passwords/* → PasswordsGateway → transact → vault.json
助手工具 → tools/pre-execute → policy gate → transact
shell 执行 → shellEnv resolver → 当前条目明文（仅当未封存、已启用注入且非 high）
```

旧版空保险库迁移前复制为时间戳备份；非空旧库不自动修改。
