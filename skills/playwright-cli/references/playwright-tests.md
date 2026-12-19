# 运行 Playwright 测试

要运行 Playwright 测试，请使用 `npx playwright test` 命令或包管理器脚本。为避免打开交互式 HTML 报告，请使用 `PLAYWRIGHT_HTML_OPEN=never` 环境变量。

```bash
# Run all tests
PLAYWRIGHT_HTML_OPEN=never npx playwright test

# Run all tests through a custom npm script
PLAYWRIGHT_HTML_OPEN=never npm run special-test-command
```

# 调试 Playwright 测试

要调试失败的 Playwright 测试，请使用 `--debug=cli` 选项运行它。此命令会在测试开始时暂停并打印调试说明。

**重要**：在后台运行该命令，并检查输出，直到打印出 "Debugging Instructions"。请确保在完成后停止该命令。

一旦打印出包含会话名称的说明，请使用 `playwright-cli` 附加到该会话并浏览页面。

```bash
# Run the test
PLAYWRIGHT_HTML_OPEN=never npx playwright test --debug=cli
# ...
# ... debugging instructions for "tw-abcdef" session ...
# ...

# Attach to the test
playwright-cli attach tw-abcdef
```

在探索并寻找修复方法时，保持测试在后台运行。
测试会在开始时暂停，因此你应当单步跳过或暂停在问题最可能出现的位置。

你使用 `playwright-cli` 执行的每个操作都会生成对应的 Playwright TypeScript 代码。
这些代码会显示在输出中，可以直接复制到测试里。大多数情况下，应该更新具体的 locator 或断言，但也可能是应用本身存在 bug。请自行判断。

修复测试后，停止后台的测试运行。重新运行以检查测试是否通过。
