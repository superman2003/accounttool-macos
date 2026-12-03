# AccountTool

AccountTool 是一个 Python 桌面工具，用于给你拥有或获准管理的 ChatGPT 账号换绑邮箱并更新 TOTP 双重验证。支持单账号操作、批量配对和进度恢复。

## 从源码运行

使用带 Tkinter 的 Python 3.12。Windows 和 macOS Apple Silicon 的依赖会按平台安装。

```sh
python -m pip install -r requirements.txt
python account_tool_gui.py
```

使用「浏览器换绑」功能需要安装 Microsoft Edge。连接设置支持 HTTP、HTTPS 和 SOCKS5 代理。

## 批量换绑

1. 在「原账号列表」按每行 `邮箱----密码----2FA密钥` 导入。
2. 在「目的邮箱池导入」按每行 `邮箱----接码API` 导入。
3. 点击「校验并抽取」，核对配对后开始执行。

批量任务会在登录前检查目的邮箱的接码 API。若返回 `602`，工具会自动剔除该目的邮箱。已换绑或进度待确认的任务沿用原来的恢复流程。再次「校验并抽取」时会从可用邮箱中重新配对。邮箱池没有备用邮箱时，先导入新的目的邮箱。

## 本地数据

Windows 打包版把数据保存在 EXE 同目录。macOS 把数据保存在 `~/Library/Application Support/AccountTool`。输入草稿分别由 Windows DPAPI 和 macOS 钥匙串保护。`success.txt` 和任务恢复文件可能含有密码、2FA 密钥或会话令牌，请避免共享这些文件及接码 API 配置、抓包和浏览器资料。

## 开发

运行 `python -m unittest discover` 执行测试。GUI 测试需要桌面环境，浏览器测试需要 Edge。默认使用「Build macOS arm64」工作流的手动触发入口构建 M1 版。

本项目采用 [MIT 许可证](LICENSE)。
