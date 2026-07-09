# DeepSeek API 状态监控小组件

一个精美的液态玻璃效果 Web 应用，用于在手机上查看 DeepSeek API 状态。

## 功能特点

- 💎 **液态玻璃效果**：精美的 UI 设计，支持动态液态动画
- 📱 **PWA 支持**：可添加到手机主屏幕，像原生 APP 一样使用
- 💰 **余额监控**：实时显示剩余金额（数字 + 进度条）
- 📊 **用量监控**：显示各模型 token 用量（数字 + 进度条）
- 🚨 **智能告警**：
  - 余额为 0 元时弹窗提醒
  - 单模型用量达 10,000 token 时弹窗提醒
- 🛡️ **防屏蔽弹窗**：多重提醒机制（模态框 + 浏览器通知 + 声音 + 振动）
- 🔒 **安全防护**：
  - CSRF 保护
  - 速率限制（防 DDoS）
  - 输入清理（防 XSS）
  - SSL 验证
  - 请求重试机制
- ⏱️ **自动更新**：每 30 秒自动刷新数据

## 安装与使用

### 1. 安装依赖

```bash
pip install flask requests urllib3
# 可选：生成图标需要
pip install Pillow
```

### 2. 配置 API Key

设置环境变量：
```bash
export DEEPSEEK_API_KEY="your_api_key_here"
```

或在代码中直接修改 `DEEPSEEK_API_KEY` 变量。

### 3. 运行程序

```bash
python deepseek_monitor.py
```

### 4. 在手机访问

1. 确保手机和电脑在同一 WiFi 网络
2. 查看电脑的 IP 地址（如 `192.168.1.100`）
3. 在手机浏览器访问：`http://[电脑IP]:5000`
4. 点击浏览器菜单中的"添加到主屏幕"
5. 现在可以像 APP 一样使用了！

## 自定义配置

在代码开头修改以下参数：

```python
# 刷新间隔（秒）
REFRESH_INTERVAL = 30

# 告警阈值
BALANCE_WARNING_THRESHOLD = 0.0      # 余额为 0 时告警
TOKEN_USAGE_WARNING_THRESHOLD = 10000  # 单模型用量达 10000 token 时告警

# 安全配置
MAX_REQUESTS_PER_MINUTE = 60  # 每分钟最大请求数
```

## 安全特性说明

### 防系统屏蔽弹窗
- 使用自定义模态框而非 `alert()`
- 支持浏览器 Push 通知（需用户授权）
- 播放提示音
- 移动设备振动反馈

### 防网络攻击
- **CSRF 保护**：所有请求携带令牌验证
- **速率限制**：限制每分钟请求数，防止暴力攻击
- **输入清理**：过滤危险字符，防止 XSS
- **SSL 验证**：确保 API 通信安全
- **请求重试**：网络异常时自动重试

## 注意事项

1. **API 端点**：代码中的 API 端点（`/v1/balance`、`/v1/usage`）需要根据 DeepSeek 官方文档调整
2. **生产环境**：建议使用 HTTPS、Redis 会话存储、更严格的主机验证
3. **后台运行**：可使用 `nohup` 或 systemd 让服务持续运行

## 技术栈

- Python 3
- Flask（Web 框架）
- Requests（HTTP 客户端）
- HTML5/CSS3（液态玻璃效果）
- JavaScript（PWA、实时更新）
- Service Worker（离线缓存）

## 许可证

MIT License
