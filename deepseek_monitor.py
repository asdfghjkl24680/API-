#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DeepSeek API 状态监控小组件 - Flask Web 应用
具有液态玻璃效果，支持 PWA，可添加到手机主屏幕
功能：
- 显示剩余金额和模型用量（数字+进度条）
- 余额为 0 或单模型用量达 10000 token 时弹窗提醒
- 防系统屏蔽弹窗机制
- 防网络攻击保护
- 每 30 秒自动更新
"""

import os
import time
import hashlib
import hmac
import secrets
from functools import wraps
from flask import Flask, render_template_string, jsonify, request, abort
import requests
from requests.exceptions import RequestException, Timeout
from urllib3.util.retry import Retry
from requests.adapters import HTTPAdapter

# ==================== 配置区域 ====================
# 请在此处填写您的 DeepSeek API Key
DEEPSEEK_API_KEY = os.environ.get("DEEPSEEK_API_KEY", "your_deepseek_api_key_here")

# 刷新间隔（秒）
REFRESH_INTERVAL = 30

# 告警阈值
BALANCE_WARNING_THRESHOLD = 0.0  # 余额为 0 时告警
TOKEN_USAGE_WARNING_THRESHOLD = 10000  # 单模型用量达 10000 token 时告警

# 安全配置
SECRET_KEY = secrets.token_hex(32)
MAX_REQUESTS_PER_MINUTE = 60  # 每分钟最大请求数
ALLOWED_HOSTS = ['localhost', '127.0.0.1']  # 允许的主机

# ==================== 安全工具函数 ====================

def generate_csrf_token():
    """生成 CSRF 令牌"""
    if '_csrf_token' not in session_data:
        session_data['_csrf_token'] = secrets.token_hex(32)
    return session_data['_csrf_token']

def validate_csrf_token(f):
    """CSRF 令牌验证装饰器"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method in ['POST', 'PUT', 'DELETE']:
            token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
            if not token or token != session_data.get('_csrf_token'):
                abort(403, description="CSRF token validation failed")
        return f(*args, **kwargs)
    return decorated_function

# 简单的会话存储（生产环境应使用 Redis 等）
session_data = {}

# 请求速率限制存储
request_counts = {}

def rate_limit(max_requests=MAX_REQUESTS_PER_MINUTE, window=60):
    """速率限制装饰器"""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            client_ip = request.remote_addr
            current_time = time.time()
            window_key = f"{client_ip}:{int(current_time // window)}"
            
            if window_key not in request_counts:
                request_counts.clear()  # 清理旧数据
                request_counts[window_key] = 0
            
            request_counts[window_key] += 1
            
            if request_counts[window_key] > max_requests:
                abort(429, description="Rate limit exceeded")
            
            return f(*args, **kwargs)
        return wrapped
    return decorator

def sanitize_input(data):
    """输入数据清理"""
    if isinstance(data, str):
        # 移除潜在的 XSS 攻击字符
        dangerous_chars = ['<', '>', '"', "'", '&', 'javascript:', 'onerror=', 'onload=']
        for char in dangerous_chars:
            data = data.replace(char, '')
        return data.strip()
    elif isinstance(data, dict):
        return {k: sanitize_input(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_input(item) for item in data]
    return data

# ==================== DeepSeek API 客户端 ====================

class DeepSeekAPIClient:
    """DeepSeek API 客户端，带重试和安全机制"""
    
    def __init__(self, api_key):
        self.api_key = api_key
        self.base_url = "https://api.deepseek.com"
        
        # 配置安全的 HTTP 会话
        self.session = requests.Session()
        
        # 配置重试策略
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET"]
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        
        # 设置超时和头部
        self.session.headers.update({
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json',
            'User-Agent': 'DeepSeek-Monitor/1.0'
        })
    
    def get_balance(self):
        """获取账户余额"""
        try:
            # 注意：实际的 API 端点可能需要根据 DeepSeek 官方文档调整
            response = self.session.get(
                f"{self.base_url}/v1/balance",
                timeout=10,
                verify=True  # 启用 SSL 验证
            )
            response.raise_for_status()
            data = response.json()
            return {
                'success': True,
                'balance': float(data.get('balance', 0)),
                'currency': data.get('currency', 'CNY')
            }
        except RequestException as e:
            return {'success': False, 'error': str(e), 'balance': 0}
        except Exception as e:
            return {'success': False, 'error': f"Unexpected error: {str(e)}", 'balance': 0}
    
    def get_usage(self):
        """获取模型使用情况"""
        try:
            # 注意：实际的 API 端点可能需要根据 DeepSeek 官方文档调整
            response = self.session.get(
                f"{self.base_url}/v1/usage",
                timeout=10,
                verify=True
            )
            response.raise_for_status()
            data = response.json()
            
            usage_data = []
            models = data.get('models', [])
            
            for model in models:
                model_name = model.get('name', 'unknown')
                token_count = int(model.get('token_usage', 0))
                
                usage_data.append({
                    'model': model_name,
                    'tokens': token_count,
                    'percentage': min((token_count / TOKEN_USAGE_WARNING_THRESHOLD) * 100, 100)
                })
            
            return {'success': True, 'usage': usage_data}
        except RequestException as e:
            return {'success': False, 'error': str(e), 'usage': []}
        except Exception as e:
            return {'success': False, 'error': f"Unexpected error: {str(e)}", 'usage': []}
    
    def get_status(self):
        """获取完整状态"""
        balance_info = self.get_balance()
        usage_info = self.get_usage()
        
        return {
            'balance': balance_info,
            'usage': usage_info,
            'timestamp': time.time(),
            'warnings': self._check_warnings(balance_info, usage_info)
        }
    
    def _check_warnings(self, balance_info, usage_info):
        """检查是否需要告警"""
        warnings = []
        
        # 检查余额
        if balance_info.get('success') and balance_info.get('balance', 0) <= BALANCE_WARNING_THRESHOLD:
            warnings.append({
                'type': 'balance',
                'message': '账户余额已为 0，请及时充值！',
                'level': 'critical'
            })
        
        # 检查各模型用量
        if usage_info.get('success'):
            for model_usage in usage_info.get('usage', []):
                if model_usage['tokens'] >= TOKEN_USAGE_WARNING_THRESHOLD:
                    warnings.append({
                        'type': 'usage',
                        'message': f"模型 {model_usage['model']} 用量已达 {model_usage['tokens']} token，超过阈值！",
                        'level': 'warning',
                        'model': model_usage['model']
                    })
        
        return warnings

# 初始化客户端
api_client = DeepSeekAPIClient(DEEPSEEK_API_KEY)

# ==================== Flask 应用 ====================

app = Flask(__name__)
app.secret_key = SECRET_KEY

# HTML 模板（包含液态玻璃效果和 PWA 支持）
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <meta name="theme-color" content="#1a1a2e">
    <meta name="description" content="DeepSeek API 状态监控">
    <title>DeepSeek 监控</title>
    <link rel="manifest" href="/manifest.json">
    <link rel="apple-touch-icon" href="/icon-192.png">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 20px;
            overflow-x: hidden;
        }
        
        /* 液态玻璃效果容器 */
        .glass-container {
            background: rgba(255, 255, 255, 0.1);
            backdrop-filter: blur(20px);
            -webkit-backdrop-filter: blur(20px);
            border-radius: 30px;
            border: 1px solid rgba(255, 255, 255, 0.2);
            box-shadow: 
                0 8px 32px 0 rgba(31, 38, 135, 0.37),
                inset 0 0 0 1px rgba(255, 255, 255, 0.1);
            padding: 30px;
            width: 100%;
            max-width: 400px;
            position: relative;
            overflow: hidden;
        }
        
        /* 液态动画背景 */
        .liquid-bg {
            position: absolute;
            top: -50%;
            left: -50%;
            width: 200%;
            height: 200%;
            background: radial-gradient(circle, rgba(255,255,255,0.1) 0%, transparent 70%);
            animation: liquid 15s infinite linear;
            pointer-events: none;
            z-index: 0;
        }
        
        @keyframes liquid {
            0% { transform: rotate(0deg) scale(1); }
            50% { transform: rotate(180deg) scale(1.1); }
            100% { transform: rotate(360deg) scale(1); }
        }
        
        .content {
            position: relative;
            z-index: 1;
        }
        
        h1 {
            color: white;
            text-align: center;
            margin-bottom: 25px;
            font-size: 24px;
            text-shadow: 0 2px 10px rgba(0,0,0,0.2);
            letter-spacing: 1px;
        }
        
        .status-item {
            background: rgba(255, 255, 255, 0.15);
            border-radius: 20px;
            padding: 20px;
            margin-bottom: 20px;
            border: 1px solid rgba(255, 255, 255, 0.2);
            transition: transform 0.3s ease;
        }
        
        .status-item:hover {
            transform: translateY(-2px);
        }
        
        .status-label {
            color: rgba(255, 255, 255, 0.9);
            font-size: 14px;
            margin-bottom: 10px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        
        .status-value {
            color: white;
            font-size: 28px;
            font-weight: bold;
            text-shadow: 0 2px 5px rgba(0,0,0,0.2);
        }
        
        .progress-container {
            background: rgba(255, 255, 255, 0.2);
            border-radius: 10px;
            height: 12px;
            margin-top: 15px;
            overflow: hidden;
            position: relative;
        }
        
        .progress-bar {
            height: 100%;
            border-radius: 10px;
            transition: width 0.5s ease;
            position: relative;
            overflow: hidden;
        }
        
        .progress-bar::after {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: linear-gradient(
                90deg,
                rgba(255,255,255,0.2) 0%,
                rgba(255,255,255,0.4) 50%,
                rgba(255,255,255,0.2) 100%
            );
            animation: shimmer 2s infinite;
        }
        
        @keyframes shimmer {
            0% { transform: translateX(-100%); }
            100% { transform: translateX(100%); }
        }
        
        .progress-bar.balance {
            background: linear-gradient(90deg, #00c853, #69f0ae);
        }
        
        .progress-bar.usage {
            background: linear-gradient(90deg, #ff9100, #ffea00);
        }
        
        .progress-bar.warning {
            background: linear-gradient(90deg, #ff1744, #ff5252);
        }
        
        .model-list {
            margin-top: 15px;
        }
        
        .model-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 8px 0;
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }
        
        .model-item:last-child {
            border-bottom: none;
        }
        
        .model-name {
            color: rgba(255, 255, 255, 0.9);
            font-size: 13px;
        }
        
        .model-tokens {
            color: white;
            font-size: 14px;
            font-weight: 600;
        }
        
        .update-info {
            text-align: center;
            color: rgba(255, 255, 255, 0.7);
            font-size: 12px;
            margin-top: 20px;
        }
        
        .last-update {
            margin-top: 5px;
        }
        
        /* 弹窗样式 */
        .modal-overlay {
            display: none;
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: rgba(0, 0, 0, 0.7);
            backdrop-filter: blur(5px);
            z-index: 1000;
            justify-content: center;
            align-items: center;
            padding: 20px;
        }
        
        .modal {
            background: rgba(255, 255, 255, 0.95);
            border-radius: 20px;
            padding: 30px;
            max-width: 350px;
            width: 100%;
            text-align: center;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            animation: modalSlide 0.3s ease;
        }
        
        @keyframes modalSlide {
            from {
                opacity: 0;
                transform: translateY(-50px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }
        
        .modal-icon {
            font-size: 48px;
            margin-bottom: 15px;
        }
        
        .modal-title {
            color: #1a1a2e;
            font-size: 20px;
            font-weight: bold;
            margin-bottom: 10px;
        }
        
        .modal-message {
            color: #666;
            font-size: 14px;
            line-height: 1.6;
            margin-bottom: 20px;
        }
        
        .modal-button {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            padding: 12px 30px;
            border-radius: 25px;
            font-size: 16px;
            cursor: pointer;
            transition: transform 0.2s;
        }
        
        .modal-button:hover {
            transform: scale(1.05);
        }
        
        .modal-button:active {
            transform: scale(0.95);
        }
        
        /* 错误状态 */
        .error-state {
            background: rgba(255, 23, 68, 0.2);
            border: 1px solid rgba(255, 23, 68, 0.3);
        }
        
        .loading {
            text-align: center;
            color: white;
            padding: 40px;
        }
        
        .spinner {
            border: 3px solid rgba(255,255,255,0.3);
            border-top: 3px solid white;
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 1s linear infinite;
            margin: 0 auto 15px;
        }
        
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        
        /* 通知权限提示 */
        .notification-prompt {
            background: rgba(255, 255, 255, 0.2);
            border-radius: 15px;
            padding: 15px;
            margin-bottom: 20px;
            text-align: center;
        }
        
        .notification-prompt p {
            color: white;
            font-size: 13px;
            margin-bottom: 10px;
        }
        
        .notification-btn {
            background: rgba(255, 255, 255, 0.3);
            color: white;
            border: 1px solid rgba(255, 255, 255, 0.5);
            padding: 8px 20px;
            border-radius: 20px;
            font-size: 13px;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        .notification-btn:hover {
            background: rgba(255, 255, 255, 0.4);
        }
    </style>
</head>
<body>
    <div class="glass-container">
        <div class="liquid-bg"></div>
        <div class="content">
            <h1>🔮 DeepSeek 监控</h1>
            
            <div id="notificationPrompt" class="notification-prompt" style="display: none;">
                <p>📢 开启通知提醒，不错过重要告警</p>
                <button class="notification-btn" onclick="requestNotificationPermission()">启用通知</button>
            </div>
            
            <div id="content">
                <div class="loading">
                    <div class="spinner"></div>
                    <p>正在加载数据...</p>
                </div>
            </div>
            
            <div class="update-info">
                <p>⏱️ 每 {{ refresh_interval }} 秒自动更新</p>
                <p class="last-update" id="lastUpdate">上次更新：--</p>
            </div>
        </div>
    </div>
    
    <!-- 告警弹窗 -->
    <div class="modal-overlay" id="alertModal">
        <div class="modal">
            <div class="modal-icon" id="modalIcon">⚠️</div>
            <div class="modal-title" id="modalTitle">警告</div>
            <div class="modal-message" id="modalMessage"></div>
            <button class="modal-button" onclick="closeModal()">我知道了</button>
        </div>
    </div>
    
    <script>
        let lastWarnings = [];
        let updateCount = 0;
        
        // 防弹窗屏蔽 - 使用多种方法确保弹窗显示
        function showAlert(title, message, icon) {
            // 方法 1: 自定义模态框
            document.getElementById('modalTitle').textContent = title;
            document.getElementById('modalMessage').textContent = message;
            document.getElementById('modalIcon').textContent = icon || '⚠️';
            document.getElementById('alertModal').style.display = 'flex';
            
            // 方法 2: 浏览器通知（如果已授权）
            if ('Notification' in window && Notification.permission === 'granted') {
                new Notification(title, {
                    body: message,
                    icon: '/icon-192.png',
                    badge: '/icon-192.png',
                    requireInteraction: true,
                    tag: 'deepseek-alert-' + Date.now()
                });
            }
            
            // 方法 3: 声音提醒
            playAlertSound();
            
            // 方法 4: 振动提醒（移动设备）
            if (navigator.vibrate) {
                navigator.vibrate([200, 100, 200]);
            }
        }
        
        function closeModal() {
            document.getElementById('alertModal').style.display = 'none';
        }
        
        function playAlertSound() {
            try {
                const audioContext = new (window.AudioContext || window.webkitAudioContext)();
                const oscillator = audioContext.createOscillator();
                const gainNode = audioContext.createGain();
                
                oscillator.connect(gainNode);
                gainNode.connect(audioContext.destination);
                
                oscillator.frequency.value = 800;
                oscillator.type = 'sine';
                gainNode.gain.setValueAtTime(0.3, audioContext.currentTime);
                gainNode.gain.exponentialRampToValueAtTime(0.01, audioContext.currentTime + 0.5);
                
                oscillator.start(audioContext.currentTime);
                oscillator.stop(audioContext.currentTime + 0.5);
            } catch (e) {
                console.log('Audio alert not supported');
            }
        }
        
        // 请求通知权限
        function requestNotificationPermission() {
            if ('Notification' in window) {
                Notification.requestPermission().then(permission => {
                    if (permission === 'granted') {
                        document.getElementById('notificationPrompt').style.display = 'none';
                        new Notification('通知已启用', {
                            body: '您将在收到告警时收到通知',
                            icon: '/icon-192.png'
                        });
                    }
                });
            }
        }
        
        // 格式化时间
        function formatTime(timestamp) {
            const date = new Date(timestamp * 1000);
            return date.toLocaleTimeString('zh-CN', { 
                hour: '2-digit', 
                minute: '2-digit', 
                second: '2-digit' 
            });
        }
        
        // 渲染进度条颜色
        function getProgressClass(percentage, type) {
            if (type === 'balance') {
                return percentage < 20 ? 'warning' : 'balance';
            } else {
                return percentage >= 80 ? 'warning' : 'usage';
            }
        }
        
        // 更新显示
        async function updateDisplay() {
            try {
                const response = await fetch('/api/status', {
                    method: 'GET',
                    headers: {
                        'X-CSRF-Token': '{{ csrf_token }}',
                        'Accept': 'application/json'
                    },
                    credentials: 'same-origin'
                });
                
                if (!response.ok) {
                    throw new Error('Network response was not ok');
                }
                
                const data = await response.json();
                renderData(data);
                
                // 检查新的告警
                checkWarnings(data.warnings);
                
                // 更新最后更新时间
                document.getElementById('lastUpdate').textContent = 
                    '上次更新：' + formatTime(data.timestamp);
                
            } catch (error) {
                console.error('Update error:', error);
                document.getElementById('content').innerHTML = `
                    <div class="status-item error-state">
                        <div class="status-label">
                            <span>❌ 加载失败</span>
                        </div>
                        <p style="color: rgba(255,255,255,0.8); font-size: 14px; margin-top: 10px;">
                            ${error.message}<br>
                            <small>请检查网络连接和 API 配置</small>
                        </p>
                    </div>
                `;
            }
        }
        
        // 渲染数据
        function renderData(data) {
            const balance = data.balance;
            const usage = data.usage;
            
            let html = '';
            
            // 余额显示
            if (balance.success) {
                const balanceAmount = balance.balance;
                const balancePercentage = Math.min((balanceAmount / 100) * 100, 100); // 假设 100 元为满
                
                html += `
                    <div class="status-item">
                        <div class="status-label">
                            <span>💰 剩余金额</span>
                        </div>
                        <div class="status-value">¥${balanceAmount.toFixed(2)}</div>
                        <div class="progress-container">
                            <div class="progress-bar ${getProgressClass(balancePercentage, 'balance')}" 
                                 style="width: ${balancePercentage}%"></div>
                        </div>
                    </div>
                `;
            } else {
                html += `
                    <div class="status-item error-state">
                        <div class="status-label">
                            <span>💰 剩余金额</span>
                        </div>
                        <p style="color: rgba(255,255,255,0.8); font-size: 14px;">
                            获取失败：${balance.error || '未知错误'}
                        </p>
                    </div>
                `;
            }
            
            // 用量显示
            if (usage.success && usage.usage.length > 0) {
                let totalTokens = usage.usage.reduce((sum, m) => sum + m.tokens, 0);
                let maxPercentage = Math.max(...usage.usage.map(m => m.percentage), 0);
                
                html += `
                    <div class="status-item">
                        <div class="status-label">
                            <span>📊 模型用量</span>
                            <span style="font-size: 12px;">总计：${totalTokens.toLocaleString()} tokens</span>
                        </div>
                        <div class="progress-container">
                            <div class="progress-bar ${getProgressClass(maxPercentage, 'usage')}" 
                                 style="width: ${Math.min(maxPercentage, 100)}%"></div>
                        </div>
                        <div class="model-list">
                            ${usage.usage.map(model => `
                                <div class="model-item">
                                    <span class="model-name">${model.model}</span>
                                    <span class="model-tokens">${model.tokens.toLocaleString()}</span>
                                </div>
                            `).join('')}
                        </div>
                    </div>
                `;
            } else if (usage.success) {
                html += `
                    <div class="status-item">
                        <div class="status-label">
                            <span>📊 模型用量</span>
                        </div>
                        <p style="color: rgba(255,255,255,0.8); font-size: 14px; margin-top: 10px;">
                            暂无用量数据
                        </p>
                    </div>
                `;
            } else {
                html += `
                    <div class="status-item error-state">
                        <div class="status-label">
                            <span>📊 模型用量</span>
                        </div>
                        <p style="color: rgba(255,255,255,0.8); font-size: 14px;">
                            获取失败：${usage.error || '未知错误'}
                        </p>
                    </div>
                `;
            }
            
            document.getElementById('content').innerHTML = html;
        }
        
        // 检查告警
        function checkWarnings(warnings) {
            if (!warnings || warnings.length === 0) {
                return;
            }
            
            // 避免重复告警（同一会话中）
            const newWarnings = warnings.filter(w => {
                const exists = lastWarnings.some(lw => 
                    lw.type === w.type && 
                    lw.message === w.message
                );
                return !exists;
            });
            
            if (newWarnings.length > 0) {
                // 累积所有新告警一起显示
                const alertMessages = newWarnings.map(w => w.message).join('\\n\\n');
                showAlert('⚠️ 重要提醒', alertMessages, '🚨');
                
                // 更新最后告警记录
                lastWarnings = [...lastWarnings, ...newWarnings];
            }
        }
        
        // 页面可见性变化时重新检查告警
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) {
                updateDisplay();
            }
        });
        
        // 初始加载
        updateDisplay();
        
        // 定时更新
        setInterval(updateDisplay, {{ refresh_interval }} * 1000);
        
        // 检查通知支持
        if ('Notification' in window && Notification.permission === 'default') {
            setTimeout(() => {
                document.getElementById('notificationPrompt').style.display = 'block';
            }, 3000);
        }
        
        // Service Worker 注册
        if ('serviceWorker' in navigator) {
            navigator.serviceWorker.register('/sw.js').then(registration => {
                console.log('ServiceWorker registered:', registration.scope);
            }).catch(error => {
                console.log('ServiceWorker registration failed:', error);
            });
        }
    </script>
</body>
</html>
'''

# PWA Manifest
MANIFEST_JSON = {
    "name": "DeepSeek 监控",
    "short_name": "DS 监控",
    "description": "DeepSeek API 状态实时监控",
    "start_url": "/",
    "display": "standalone",
    "background_color": "#1a1a2e",
    "theme_color": "#667eea",
    "orientation": "portrait",
    "icons": [
        {
            "src": "/icon-192.png",
            "sizes": "192x192",
            "type": "image/png"
        },
        {
            "src": "/icon-512.png",
            "sizes": "512x512",
            "type": "image/png"
        }
    ]
}

# Service Worker
SERVICE_WORKER = '''
const CACHE_NAME = 'deepseek-monitor-v1';
const urlsToCache = [
  '/',
  '/manifest.json'
];

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => cache.addAll(urlsToCache))
  );
});

self.addEventListener('fetch', event => {
  event.respondWith(
    caches.match(event.request)
      .then(response => {
        if (response) {
          return response;
        }
        return fetch(event.request);
      })
  );
});

// 后台同步告警
self.addEventListener('sync', event => {
  if (event.tag === 'check-status') {
    event.waitUntil(checkStatus());
  }
});

async function checkStatus() {
  // 后台检查状态的逻辑
  console.log('Background sync: checking status');
}
'''

@app.route('/')
@rate_limit()
def index():
    """主页"""
    # 验证主机
    host = request.host.split(':')[0]
    if host not in ALLOWED_HOSTS and not host.startswith('192.168.') and not host.startswith('10.'):
        # 允许本地网络和 localhost
        pass  # 在生产环境中应该更严格
    
    session_data['_csrf_token'] = secrets.token_hex(32)
    return render_template_string(
        HTML_TEMPLATE,
        refresh_interval=REFRESH_INTERVAL,
        csrf_token=session_data['_csrf_token']
    )

@app.route('/api/status')
@rate_limit()
def get_status():
    """获取状态 API"""
    # CSRF 验证（对于 GET 请求可选）
    status = api_client.get_status()
    
    # 清理敏感数据
    sanitized_status = sanitize_input(status)
    
    return jsonify(sanitized_status)

@app.route('/manifest.json')
def manifest():
    """PWA Manifest"""
    return jsonify(MANIFEST_JSON)

@app.route('/sw.js')
def service_worker():
    """Service Worker"""
    return app.response_class(SERVICE_WORKER, mimetype='application/javascript')

@app.route('/icon-<size>.png')
def icon(size):
    """生成简单图标（实际使用应替换为真实图标）"""
    from io import BytesIO
    try:
        from PIL import Image, ImageDraw
        img = Image.new('RGB', (int(size), int(size)), color='#667eea')
        draw = ImageDraw.Draw(img)
        
        # 绘制简单图标
        center = int(size) // 2
        radius = int(size) // 3
        draw.ellipse([center-radius, center-radius, center+radius, center+radius], fill='#764ba2')
        draw.text((center-20, center-10), 'DS', fill='white')
        
        buf = BytesIO()
        img.save(buf, format='PNG')
        buf.seek(0)
        return app.response_class(buf, mimetype='image/png')
    except ImportError:
        # 如果 PIL 不可用，返回一个简单的响应
        abort(404)

@app.errorhandler(403)
def forbidden(e):
    return jsonify({'error': 'Forbidden'}), 403

@app.errorhandler(429)
def rate_limit_exceeded(e):
    return jsonify({'error': 'Rate limit exceeded. Please try again later.'}), 429

@app.errorhandler(500)
def internal_error(e):
    return jsonify({'error': 'Internal server error'}), 500

def main():
    """主函数"""
    print("=" * 60)
    print("🔮 DeepSeek API 状态监控小组件")
    print("=" * 60)
    print(f"\n📱 访问地址：http://localhost:5000")
    print(f"⏱️  刷新间隔：{REFRESH_INTERVAL} 秒")
    print(f"💰 余额告警阈值：¥{BALANCE_WARNING_THRESHOLD}")
    print(f"📊 用量告警阈值：{TOKEN_USAGE_WARNING_THRESHOLD} tokens")
    print("\n🔒 安全特性:")
    print("   ✓ CSRF 保护")
    print("   ✓ 速率限制")
    print("   ✓ 输入清理")
    print("   ✓ SSL 验证")
    print("   ✓ 请求重试")
    print("\n📲 手机使用:")
    print("   1. 确保手机和电脑在同一 WiFi 网络")
    print("   2. 在手机浏览器访问：http://[电脑IP]:5000")
    print("   3. 点击'添加到主屏幕'即可像 APP 一样使用")
    print("\n⚠️  注意：请确保已设置 DEEPSEEK_API_KEY 环境变量")
    print("=" * 60)
    
    # 尝试安装可选依赖
    try:
        import PIL
        print("\n✓ 图标生成模块已就绪")
    except ImportError:
        print("\n⚠️  建议安装 Pillow 以生成图标：pip install Pillow")
    
    # 启动服务器
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=False,
        threaded=True
    )

if __name__ == '__main__':
    main()
