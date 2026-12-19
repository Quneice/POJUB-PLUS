# 视频录制

将浏览器自动化会话录制为视频，用于调试、文档记录或验证。生成 WebM（VP8/VP9 编解码器）。

## 基本录制

```bash
# Open browser first
playwright-cli open

# Start recording
playwright-cli video-start demo.webm

# Add a chapter marker for section transitions
playwright-cli video-chapter "Getting Started" --description="Opening the homepage" --duration=2000

# Navigate and perform actions
playwright-cli goto https://example.com
playwright-cli snapshot
playwright-cli click e1

# Add another chapter
playwright-cli video-chapter "Filling Form" --description="Entering test data" --duration=2000
playwright-cli fill e2 "test input"

# Stop and save
playwright-cli video-stop
```

## 最佳实践

### 1. 使用描述性的文件名

```bash
# Include context in filename
playwright-cli video-start recordings/login-flow-2024-01-15.webm
playwright-cli video-start recordings/checkout-test-run-42.webm
```

### 2. 录制完整的演示脚本。

当为用户录制视频或将其作为工作证明时，最佳做法是创建代码片段并通过 run-code 执行。
这样可以插入适当的停顿并在视频中添加注释。Playwright 为此新增了相关 API。

1) 使用 CLI 执行场景并记录所有定位器和操作。高亮时需要这些定位器来获取其边界框。
2) 创建包含预期视频脚本的文件（见下文）。使用带 delay 的 pressSequentially 实现自然的打字效果，并设置合理的停顿。
3) 使用 playwright-cli run-code --filename your-script.js

**重要**：覆盖层（overlay）的样式为 `pointer-events: none` —— 它们不会干扰页面交互。在页面上点击、填写或执行任何操作时，你都可以放心地保持粘性覆盖层可见。

```js
async page => {
  await page.screencast.start({ path: 'video.webm', size: { width: 1280, height: 800 } });
  await page.goto('https://demo.playwright.dev/todomvc');

  // Show a chapter card — blurs the page and shows a dialog.
  // Blocks until duration expires, then auto-removes.
  // Use this for simple use cases, but always feel free to hand-craft your own beautiful
  // overlay via await page.screencast.showOverlay().
  await page.screencast.showChapter('Adding Todo Items', {
    description: 'We will add several items to the todo list.',
    duration: 2000,
  });

  // Perform action
  await page.getByRole('textbox', { name: 'What needs to be done?' }).pressSequentially('Walk the dog', { delay: 60 });
  await page.getByRole('textbox', { name: 'What needs to be done?' }).press('Enter');
  await page.waitForTimeout(1000);

  // Show next chapter
  await page.screencast.showChapter('Verifying Results', {
    description: 'Checking the item appeared in the list.',
    duration: 2000,
  });

  // Add a sticky annotation that stays while you perform actions.
  // Overlays are pointer-events: none, so they won't block clicks.
  const annotation = await page.screencast.showOverlay(`
    <div style="position: absolute; top: 8px; right: 8px;
      padding: 6px 12px; background: rgba(0,0,0,0.7);
      border-radius: 8px; font-size: 13px; color: white;">
      ✓ Item added successfully
    </div>
  `);

  // Perform more actions while the annotation is visible
  await page.getByRole('textbox', { name: 'What needs to be done?' }).pressSequentially('Buy groceries', { delay: 60 });
  await page.getByRole('textbox', { name: 'What needs to be done?' }).press('Enter');
  await page.waitForTimeout(1500);

  // Remove the annotation when done
  await annotation.dispose();

  // You can also highlight relevant locators and provide contextual annotations.
  const bounds = await page.getByText('Walk the dog').boundingBox();
  await page.screencast.showOverlay(`
    <div style="position: absolute;
      top: ${bounds.y}px;
      left: ${bounds.x}px;
      width: ${bounds.width}px;
      height: ${bounds.height}px;
      border: 1px solid red;">
    </div>
    <div style="position: absolute;
      top: ${bounds.y + bounds.height + 5}px;
      left: ${bounds.x + bounds.width / 2}px;
      transform: translateX(-50%);
      padding: 6px;
      background: #808080;
      border-radius: 10px;
      font-size: 14px;
      color: white;">Check it out, it is right above this text
    </div>
  `, { duration: 2000 });

  await page.screencast.stop();
}
```

大胆发挥创意，覆盖层的能力非常强大。

### 覆盖层 API 摘要

| 方法 | 使用场景 |
|--------|----------|
| `page.screencast.showChapter(title, { description?, duration?, styleSheet? })` | 全屏章节卡片，带模糊背景 —— 非常适合章节切换 |
| `page.screencast.showOverlay(html, { duration? })` | 自定义 HTML 覆盖层 —— 用于标注、标签、高亮 |
| `disposable.dispose()` | 移除未设置 duration 时添加的粘性覆盖层 |
| `page.screencast.hideOverlays()` / `page.screencast.showOverlays()` | 临时隐藏/显示所有覆盖层 |

## 追踪 vs 视频

| 特性 | 视频 | 追踪 |
|---------|-------|---------|
| 输出 | WebM 文件 | 追踪文件（可在 Trace Viewer 中查看） |
| 展示内容 | 视觉录制 | DOM 快照、网络、控制台、操作 |
| 使用场景 | 演示、文档记录 | 调试、分析 |
| 体积 | 较大 | 较小 |

## 限制

- 录制会给自动化增加少量开销
- 大型录制可能占用大量磁盘空间
