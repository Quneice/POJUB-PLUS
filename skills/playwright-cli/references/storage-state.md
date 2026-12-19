# 存储管理

管理 cookie、localStorage、sessionStorage 以及浏览器存储状态。

## 存储状态

保存并恢复完整的浏览器状态，包括 cookie 和存储。

### 保存存储状态

```bash
# Save to auto-generated filename (storage-state-{timestamp}.json)
playwright-cli state-save

# Save to specific filename
playwright-cli state-save my-auth-state.json
```

### 恢复存储状态

```bash
# Load storage state from file
playwright-cli state-load my-auth-state.json

# Reload page to apply cookies
playwright-cli open https://example.com
```

### 存储状态文件格式

保存的文件包含：

```json
{
  "cookies": [
    {
      "name": "session_id",
      "value": "abc123",
      "domain": "example.com",
      "path": "/",
      "expires": 1893456000,
      "httpOnly": true,
      "secure": true,
      "sameSite": "Lax"
    }
  ],
  "origins": [
    {
      "origin": "https://example.com",
      "localStorage": [
        { "name": "theme", "value": "dark" },
        { "name": "user_id", "value": "12345" }
      ]
    }
  ]
}
```

## Cookie

### 列出所有 Cookie

```bash
playwright-cli cookie-list
```

### 按域过滤 Cookie

```bash
playwright-cli cookie-list --domain=example.com
```

### 按路径过滤 Cookie

```bash
playwright-cli cookie-list --path=/api
```

### 获取特定 Cookie

```bash
playwright-cli cookie-get session_id
```

### 设置 Cookie

```bash
# Basic cookie
playwright-cli cookie-set session abc123

# Cookie with options
playwright-cli cookie-set session abc123 --domain=example.com --path=/ --httpOnly --secure --sameSite=Lax

# Cookie with expiration (Unix timestamp)
playwright-cli cookie-set remember_me token123 --expires=1893456000
```

### 删除 Cookie

```bash
playwright-cli cookie-delete session_id
```

### 清除所有 Cookie

```bash
playwright-cli cookie-clear
```

### 高级：多个 Cookie 或自定义选项

对于需要一次添加多个 cookie 等复杂场景，使用 `run-code`：

```bash
playwright-cli run-code "async page => {
  await page.context().addCookies([
    { name: 'session_id', value: 'sess_abc123', domain: 'example.com', path: '/', httpOnly: true },
    { name: 'preferences', value: JSON.stringify({ theme: 'dark' }), domain: 'example.com', path: '/' }
  ]);
}"
```

## Local Storage

### 列出所有 localStorage 项

```bash
playwright-cli localstorage-list
```

### 获取单个值

```bash
playwright-cli localstorage-get token
```

### 设置值

```bash
playwright-cli localstorage-set theme dark
```

### 设置 JSON 值

```bash
playwright-cli localstorage-set user_settings '{"theme":"dark","language":"en"}'
```

### 删除单个项

```bash
playwright-cli localstorage-delete token
```

### 清除所有 localStorage

```bash
playwright-cli localstorage-clear
```

### 高级：多项操作

对于需要一次设置多个值等复杂场景，使用 `run-code`：

```bash
playwright-cli run-code "async page => {
  await page.evaluate(() => {
    localStorage.setItem('token', 'jwt_abc123');
    localStorage.setItem('user_id', '12345');
    localStorage.setItem('expires_at', Date.now() + 3600000);
  });
}"
```

## Session Storage

### 列出所有 sessionStorage 项

```bash
playwright-cli sessionstorage-list
```

### 获取单个值

```bash
playwright-cli sessionstorage-get form_data
```

### 设置值

```bash
playwright-cli sessionstorage-set step 3
```

### 删除单个项

```bash
playwright-cli sessionstorage-delete step
```

### 清除 sessionStorage

```bash
playwright-cli sessionstorage-clear
```

## IndexedDB

### 列出数据库

```bash
playwright-cli run-code "async page => {
  return await page.evaluate(async () => {
    const databases = await indexedDB.databases();
    return databases;
  });
}"
```

### 删除数据库

```bash
playwright-cli run-code "async page => {
  await page.evaluate(() => {
    indexedDB.deleteDatabase('myDatabase');
  });
}"
```

## 常见模式

### 复用认证状态

```bash
# Step 1: Login and save state
playwright-cli open https://app.example.com/login
playwright-cli snapshot
playwright-cli fill e1 "user@example.com"
playwright-cli fill e2 "password123"
playwright-cli click e3

# Save the authenticated state
playwright-cli state-save auth.json

# Step 2: Later, restore state and skip login
playwright-cli state-load auth.json
playwright-cli open https://app.example.com/dashboard
# Already logged in!
```

### 保存与恢复往返测试

```bash
# Set up authentication state
playwright-cli open https://example.com
playwright-cli eval "() => { document.cookie = 'session=abc123'; localStorage.setItem('user', 'john'); }"

# Save state to file
playwright-cli state-save my-session.json

# ... later, in a new session ...

# Restore state
playwright-cli state-load my-session.json
playwright-cli open https://example.com
# Cookies and localStorage are restored!
```

## 安全注意事项

- 切勿提交包含认证令牌的存储状态文件
- 将 `*.auth-state.json` 添加到 `.gitignore`
- 自动化完成后删除状态文件
- 敏感数据请使用环境变量
- 默认情况下，会话以内存模式运行，对于敏感操作更安全
