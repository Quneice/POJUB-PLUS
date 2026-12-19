# 测试生成（规划 → 生成 → 修复）

使用 `playwright-cli` 编写和维护 Playwright 测试的端到端工作流。每个 `playwright-cli` 操作都会输出等价的 Playwright TypeScript 代码，而这些生成的代码就是每个测试的原始素材。以下各节可以独立使用：

- **生成机制** —— 其他所有功能所依赖的核心机制：操作会转换为 TypeScript，以及如何添加断言。
- **规划（Plan）** —— 探索应用，生成描述待测内容的规格文件。
- **生成（Generate）** —— 将规格转换为 Playwright 测试文件。如果规格含糊或过时则更新规格。
- **修复（Heal）** —— 诊断失败的测试，修复代码，让规格与实际行为保持一致。

规划 / 生成 / 修复依赖同一机制：在后台运行 `npx playwright test --debug=cli`，然后执行 `playwright-cli attach tw-XXXX` 以交互方式驱动暂停的页面。debug/attach 机制参见 [playwright-tests.md](playwright-tests.md)。

---

## 0. 生成机制

你通过 `playwright-cli` 执行的每个操作都会生成对应的 Playwright TypeScript 代码。这些代码会出现在输出中，可以直接复制到测试文件里。

```bash
# Start a session
playwright-cli open https://example.com/login

# Take a snapshot to see elements
playwright-cli snapshot
# Output shows: e1 [textbox "Email"], e2 [textbox "Password"], e3 [button "Sign In"]

# Fill form fields - generates code automatically
playwright-cli fill e1 "user@example.com"
# Ran Playwright code:
# await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');

playwright-cli fill e2 "password123"
# Ran Playwright code:
# await page.getByRole('textbox', { name: 'Password' }).fill('password123');

playwright-cli click e3
# Ran Playwright code:
# await page.getByRole('button', { name: 'Sign In' }).click();
```

### 构建测试文件

将生成的代码汇集到一个 Playwright 测试中：

```typescript
import { test, expect } from '@playwright/test';

test('login flow', async ({ page }) => {
  // Generated code from playwright-cli session:
  await page.goto('https://example.com/login');
  await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');
  await page.getByRole('textbox', { name: 'Password' }).fill('password123');
  await page.getByRole('button', { name: 'Sign In' }).click();

  // Add assertions
  await expect(page).toHaveURL(/.*dashboard/);
});
```

### 使用语义化定位器

生成的代码尽可能使用基于角色的定位器，它们更具弹性：

```typescript
// Generated (good - semantic)
await page.getByRole('button', { name: 'Submit' }).click();

// Avoid (fragile - CSS selectors)
await page.locator('#submit-btn').click();
```

### 先探索再录制

在录制操作之前，先获取快照以了解页面结构：

```bash
playwright-cli open https://example.com
playwright-cli snapshot
# Review the element structure
playwright-cli click e5
```

### 手动添加断言

生成的代码只捕获操作，不包含断言。请使用以下推荐的匹配器之一，在测试中添加期望：

- `toBeVisible()` —— 元素已渲染且可见
- `toHaveText(text)` —— 元素文本内容匹配
- `toHaveValue(value) / toBeEmpty()` —— input/select 的值匹配
- `toBeChecked() / toBeUnchecked()` —— checkbox 状态匹配
- `toMatchAriaSnapshot(snapshot)` —— 页面（或定位器）匹配部分无障碍快照

使用 `playwright-cli generate-locator <target>` 为断言生成定位器表达式，并使用 snapshot/eval 命令捕获期望值。

断言文本内容时，请确保生成的定位器不包含元素自身的文本。`getByTestId()` 或 `getByLabel()` 通常很适合用于文本断言。当定位器基于文本时，优先改用 `toBeVisible()`。

用于匹配的快照不必包含全部信息 —— 只捕获断言所需的内容即可。对于不稳定的值，可以使用正则表达式。

```bash
# Get a stable locator for an element ref to use in the assertion
playwright-cli --raw generate-locator e5
# getByRole('button', { name: 'Submit' })

# Capture expected text content for toHaveText
playwright-cli --raw eval "el => el.textContent" e5

# Capture expected input value for toHaveValue/toBeEmpty
playwright-cli --raw eval "el => el.value" e5

# Capture expected aria snapshot for toMatchAriaSnapshot/toBeChecked
# (whole page, or use a ref to scope to a region)
playwright-cli --raw snapshot
playwright-cli --raw snapshot e5
```

```typescript
// Generated action
await page.getByRole('button', { name: 'Submit' }).click();

// Manual assertions using the outputs above:
await expect(page.getByRole('alert', { name: 'Success' })).toBeVisible();
await expect(page.getByTestId('main-header')).toHaveText('Welcome, user');
await expect(page.getByRole('textbox', { name: 'Email' })).toHaveValue('user@example.com');
await expect(page.getByRole('checkbox', { name: 'Enable notifications' })).toBeChecked();

// toMatchAriaSnapshot on the whole page, finds a matching region
await expect(page).toMatchAriaSnapshot(`
  - heading "Welcome, user"
  - link /\\d+ new messages?/
  - button "Sign out"
`);

// toMatchAriaSnapshot scoped to a region
await expect(page.getByRole('navigation')).toMatchAriaSnapshot(`
  - link "Home"
  - link /\\d+ new messages?/
  - link "Profile"
`);
```

---

## 1. 规划

目标：生成一个规格文件（例如 `specs/<feature>.plan.md`），列出要测试的场景。**务必**将规格写入文件。

### 1.1 前置条件：工作区

在做任何事之前，先检查工作区中是否已安装 Playwright：

```bash
# Either of these confirms a workspace:
test -f playwright.config.ts || test -f playwright.config.js
npx --no-install playwright --version
```

如果尚未安装 Playwright，则初始化一个项目并让用户选择默认配置：

```bash
npm init playwright@latest
```

### 1.2 前置条件：种子测试

**种子测试**（seed test）是一个最小测试，用于给页面设定每个场景的起始状态：导航到应用、任何必需的登录、功能开关等。各场景都假定从种子*之后*的干净状态开始。`--debug=cli` 会在这项测试*内部*暂停，因此每个规划与生成会话都从种子测试开始。

最小可用种子：

```ts
// tests/seed.spec.ts
import { test } from '@playwright/test';

test('seed', async ({ page }) => {
  await page.goto('https://example.com/');
});
```

推荐做法 —— 将导航逻辑放入 fixture，让各场景测试复用：

```ts
// tests/fixtures.ts
import { test as baseTest } from '@playwright/test';
export { expect } from '@playwright/test';

export const test = baseTest.extend({
  page: async ({ page }, use) => {
    await page.goto('https://example.com/');
    await use(page);
  },
});
```

```ts
// tests/seed.spec.ts
import { test } from './fixtures';

test('seed', async ({ page }) => {
  // Fixture already navigates. This empty body tells agents where to start.
});
```

如果不存在种子测试，请创建一个至少能导航到应用的种子测试。

### 1.3 探索应用

在后台通过种子启动应用并附加：

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/seed.spec.ts --debug=cli
# wait for "Debugging Instructions" and the session name tw-XXXX
playwright-cli attach tw-XXXX
```

恢复执行让种子运行，然后探测应用：

```bash
playwright-cli resume                   # resume so that seed test runs fully
playwright-cli snapshot                 # inventory of interactive elements
playwright-cli click e5                 # follow a flow
playwright-cli eval "location.href"     # read URL / state
playwright-cli show --annotate          # ask the user to point at something
```

梳理以下内容：

- 可交互界面（表单、按钮、列表、过滤器、模态框）。
- 主要的端到端用户旅程。
- 边界情况：空状态、校验错误、超长输入、边界值。
- 持久化：刷新、local/session storage、URL fragment。
- 导航：哪些控件会改变 URL、前进/后退行为。

**重要**：不要直接用 playwright-cli 打开应用 URL，始终通过测试进入，以捕获测试中执行的自定义设置。
**重要**：探索完成后停止后台测试。

### 1.4 编写规格文件

保存到 `specs/<feature>.plan.md`。使用以下结构：

```markdown
# <Feature> Test Plan

## Application Overview

<One paragraph describing what the feature does and why it matters.>

## Test Scenarios

### 1. <Group Name>

**Seed:** `tests/seed.spec.ts`

#### 1.1. <kebab-case-scenario-name>

**File:** `tests/<group>/<kebab-case-scenario-name>.spec.ts`

**Steps:**
  1. <Concrete user step>
    - expect: <observable outcome>
    - expect: <another observable outcome>
  2. <Next step>
    - expect: <outcome>

#### 1.2. <next-scenario>
...

### 2. <Next Group>

**Seed:** `tests/seed.spec.ts`
...
```

编写指南：

- 每个场景相互独立，从种子的干净状态开始 —— 绝不要串联场景。
- 场景名称使用 kebab-case，并与测试文件名一致（`should-add-single-todo` → `should-add-single-todo.spec.ts`）。
- 覆盖正常路径、边界情况、校验、负面流程、持久化。
- 步骤以用户层面描述（“在输入框中输入 'Buy milk'”），而不是 API 层面（“调用 `fill`”）。
- 将可观察的结果写入 `- expect:` 条目；每条在生成时会变成一个断言。

---

## 2. 生成

目标：以规格文件为输入生成 Playwright 测试文件。如果规格已发生偏移，可选择更新规格。

### 2.1 输入

- **规格文件**，例如 `specs/basic-operations.plan.md`。
- **目标**：可以是单个场景（例如 `1.2`）、整个分组（`1`）或全部。
- **种子文件**：从场景所属分组的 `**Seed:**` 行读取。

### 2.2 生成单个场景

按顺序逐个处理每个目标场景（绝不要并行 —— 各场景共享种子会话）：

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test <seed-file> --debug=cli   # background
playwright-cli attach tw-XXXX
# resume
```

**不要**直接用 playwright-cli 打开应用 URL，始终通过测试进入，以捕获测试中执行的自定义设置。

逐一走查场景的 `Steps:`（使用 `playwright-cli`），将规格视为计划，将运行中的应用视为事实来源。如果某一步含糊（“点击按钮”——哪个按钮？）、引用了已不存在的元素，或与应用的实际行为相矛盾，请自行判断：更新规格使其符合应用的真实行为，然后继续。生成过程中编辑规格是预期内的。

每个操作都会打印等价的 Playwright TypeScript（参见 [生成机制](#0-how-generation-works)）：

```bash
playwright-cli snapshot                         # find refs
playwright-cli fill e3 "John Doe"               # -> page.getByRole('textbox', {...}).fill(...)
playwright-cli press Enter
playwright-cli click e7
```

针对每条 `- expect:` 条目，添加显式断言。详情参见 [生成机制](#0-how-generation-works)。

收集生成的代码，并写入规格中指定的测试文件路径：

```ts
// spec: specs/basic-operations.plan.md
// seed: tests/seed.spec.ts
import { test, expect } from './fixtures';   // or '@playwright/test' if no fixtures file

test.describe('Signing in and out', () => {
  test('should sign in', async ({ page }) => {
    // 1. Navigate to the application
    // (handled by the seed fixture)

    // 2. Type 'John Doe' into the username field
    await page.getByRole('textbox', { name: 'username' }).fill('John Doe');

    // 3. Type password
    await page.getByRole('textbox', { name: 'password' }).fill('TestPassword');

    // 4. Press Enter to submit
    await page.getByRole('textbox', { name: 'password' }).press('Enter');

    await expect(page.getByRole('heading')).toContainText('Welcome, John Doe!');
  });
});
```

规则：

- **每个文件一个测试。** 文件路径、describe 名称和测试名称逐字取自规格（去掉序号）。
- 每个编号步骤的操作之前，先加上 `// N. <step text>` 注释。
- 直接使用规格中的 describe 分组名称（不含 `1.` 序号）。
- 如果项目有 fixture 文件，从 `./fixtures` 导入；否则从 `@playwright/test` 导入。
- **重要**：在进入下一个场景之前，关闭 CLI 会话并停止后台测试。

### 2.3 生成多个场景

对目标场景逐个重复 2.2，每次之间重启种子，使每个测试都从干净的页面开始。由于生成的会话名称唯一，因此可以安全地并行 —— 只需确保每个测试运行都被停止。

### 2.4 运行生成的测试

生成完成后，运行一次新测试：

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/<group>/<scenario>.spec.ts
```

任何失败都进入第 3 节处理。

---

## 3. 修复

目标：修复失败的测试；如果应用的预期行为发生变化，则更新规格。

### 3.1 找出失败的测试

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test
```

记录失败的 `<file>:<line>` 条目列表，并逐一处理。不要尝试并行修复 —— 共享状态和单个 CLI 会话会使这种做法非常脆弱。

### 3.2 调试单个失败

在后台以调试模式运行该单个失败测试，然后附加：

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/<group>/<scenario>.spec.ts:<line> --debug=cli
# wait for "Debugging Instructions" and the tw-XXXX session name
playwright-cli attach tw-XXXX
```

测试会在开始时暂停。向前单步或运行到失败操作/断言之前，然后进行诊断：

```bash
playwright-cli snapshot                # did the element change / move / rename?
playwright-cli console                 # app-side errors?
playwright-cli requests                # failed request? wrong payload?
playwright-cli show --annotate         # ask the user to point somewhere
```

常见原因：选择器漂移、新增包装元素、label/ARIA 重命名、时序问题（过渡动画、异步加载）、应用中更新了断言文本、测试数据在多次运行之间泄漏。

用 `playwright-cli` 演练修正后的交互 —— 输出中生成的代码就是你要粘贴回测试的内容。

### 3.3 应用修复

编辑测试文件：更新定位器、断言、步骤顺序或输入，使其匹配修正后的行为。停止后台调试运行。重新运行该单个测试以确认通过。

切勿以跳过 hook 或添加 sleep 作为修复手段。绝不使用 `networkidle`。

### 3.4 与规格保持一致

打开测试文件中 `// spec:` 头部所引用的规格，并定位与该测试匹配的场景。

- **修复纯属技术性**（定位器漂移、更好的断言形式），且规格中用户层面的行为仍与应用匹配 → 不改动规格。
- **修复改变了用户可见的步骤、输入、顺序或期望结果**，而规格描述的正是这些内容 → 更新规格以匹配实际情况。保持场景 id 和文件路径稳定；只修改步骤 / expect 行。
- **无法确定应用的变化是有意为之**（规格过时）**还是回归缺陷**（测试是对的，应用错了）→ **停下来询问用户**。请提供：
  - 场景 id（例如 `2.3`），
  - 不再匹配的规格行，
  - 观察到的应用行为（引用快照片段或具体结果）。

只有在用户答复之后，才更新规格（有意变更）或将测试提交/标记为覆盖某个缺陷（回归）。

### 3.5 迭代与放弃

- 逐个修复失败；每次修复后重新运行。
- 如果经过彻底调查，你确信测试是正确的而应用有误，*并且*用户已确认这是一个 bug：将测试标记为 `test.fixme(...)`，并添加注释指向用户的决定或 issue 链接。绝不静默跳过。

---

## 交叉引用

| 场景 | 参见 |
|---|---|
| `--debug=cli` / attach 机制 | [playwright-tests.md](playwright-tests.md) |
| 在探索/生成期间模拟请求 | [request-mocking.md](request-mocking.md) |
| 管理 CLI 浏览器会话 | [session-management.md](session-management.md) |
