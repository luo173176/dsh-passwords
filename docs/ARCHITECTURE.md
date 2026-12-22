# 架构

- `lib/store.js`：字段信封加密、规范化校验、元数据 HMAC、原子写和迁移结构；新增 `header.managed` 标记。
- `lib/index.js`：Host 插件。正常桌面路径通过 `ctx.get('credentials')` 使用宿主记录 `passwords/vault-key-v1` 自动创建/解锁保险库；提供面板 RPC、模型工具策略门、环境变量注入和审计。
- `lib/policy.js` / `lib/tools.js` / `lib/audit.js`：访问模式、工具注册、事务回滚、哈希链审计。
- `lib/login-prompt.js`：无头浏览器登录卡桥。`passwords_login` 先用 `findVaultLogin(store, site, account)` 查保险库：匹配到非 high 的登录条目就直接返回账号密码（`source: vault`，不弹卡）；没有匹配才调用 `LoginPromptHub.request({ site, account })` 挂起；客户端轮询 `passwords/loginPromptPending` 弹 `LoginSavePrompt`，`loginPromptAnswer` 回传账号/密码/是否保存，`loginPromptCancel` 取消。账号/密码来自用户当场输入并点「输入」提交；`modelReveal=deny` 时不注册该工具。
- `lib/crypto.js` / `lib/totp.js` / `lib/strength.js`：密码学、TOTP 与强度校验。
- `lib/client.js`：单个简化设置页。正常首屏直接显示密码列表、搜索、新增与权限入口；新增/编辑固定为网址、名称、账号、密码四行，没有任何主密码或密码生成界面。另在 `shell.overlay` 注册 `LoginSavePrompt`：读取侧栏浏览器的 tab 地址快照（`localStorage` 的 `dsh.sidebar-browser.v1.<sessionId>`），在首次遇到登录页且保险库没有该网站条目时弹出保存卡片；提示过的网站记在 `dsh-passwords.login-prompt.v1`。

## 数据流

```text
首次加载 → credentials.modifyRecord(passwords/vault-key-v1, random 256-bit key)
        → VaultStore.createNew(managed) → vault.json

设置面板 → Typert passwords/* → PasswordsGateway → transact → vault.json
助手工具 → tools/pre-execute → policy gate → transact
shell 执行 → shellEnv resolver → 当前条目明文（仅当未封存、已启用注入且非 high）
```

旧版空保险库迁移前复制为时间戳备份；非空旧库不自动修改。

登录保存卡片：侧栏浏览器 tab 地址变化 → `LoginSavePrompt` 的 1s 轮询识别登录路径/标题（桌面 webview 另探测 `input[type=password]`）→ `passwords/add` 保存 `{ url, username, password }` 登录条目。

无头浏览器登录：`passwords_login` → `findVaultLogin`（有匹配：直接返回 `{ account, password, source: 'vault' }`）→ 无匹配：`LoginPromptHub` pending → 客户端 800ms 轮询 `passwords/loginPromptPending` → 同一张 `LoginSavePrompt` 卡片 → `passwords/loginPromptAnswer` → 工具返回 `{ account, password, saved, source: 'card' }` → 助手填无头浏览器登录表单。
