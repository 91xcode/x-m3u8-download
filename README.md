# M3U8 视频下载工具

一个基于浏览器的 M3U8 视频下载工具，支持 AES 解密、MP4 转码和流式下载，无需安装任何软件，打开网页即可使用。

## ✨ 功能特性

- 🎥 **M3U8 视频下载**：支持 M3U8 格式的视频流下载
- 🔓 **AES 解密**：自动检测并解密 AES 加密的视频片段
- 🎬 **MP4 转码**：支持将 TS 片段转码为 MP4 格式
- 📡 **流式下载**：边下载边保存，解决大文件内存不足问题
- 📊 **下载进度**：实时显示下载进度和片段状态
- 🔧 **错误重试**：自动重试失败的片段下载
- 📱 **范围下载**：支持指定片段范围进行部分下载
- ⏸️ **暂停恢复**：支持暂停和恢复下载

## 📁 项目结构

```
m3u8_sss/
├── index.html              # 主页面 - M3U8 下载界面
├── vue.js                  # Vue.js 前端框架
├── aes-decryptor.js        # AES 解密组件
├── mux-mp4.js              # MP4 转码组件
├── stream-saver.js         # 流式下载核心库
├── mitm.html               # 中间代理页面
├── serviceworker.js        # Service Worker 代理服务器
├── test_page.html          # 测试页面
├── test_script.js          # 测试脚本
└── m3u8_downloader_tampermonkey.user.js  # 油猴脚本
```

## 🛠️ 核心技术

### 流式下载架构
```
主页面 → stream-saver.js → mitm.html → serviceworker.js
  ↓           ↓               ↓            ↓
数据写入   消息传递        Service Worker  网络拦截
  ↓           ↓             注册管理        ↓
边下边存   跨页面通信      中间代理        流式响应
```

### 关键组件说明

- **stream-saver.js**：流式下载主控制器，检测浏览器兼容性，管理下载策略
- **mitm.html**：中间人代理页面，隔离主进程，专门处理下载请求
- **serviceworker.js**：Service Worker 代理服务器，拦截网络请求，返回流式数据
- **aes-decryptor.js**：AES 解密器，处理加密的视频片段
- **mux-mp4.js**：MP4 转码器，将 TS 片段转换为 MP4 格式

## 🚀 快速开始

### 环境要求

- 现代浏览器（支持 Service Worker）
- 本地 HTTP 服务器（Service Worker 不支持 file:// 协议）

### 安装运行

1. **下载项目文件**
   ```bash
   # 确保所有文件都在同一目录下
   ls -la
   # 应该看到 index.html, stream-saver.js, mitm.html, serviceworker.js 等文件
   ```

2. **启动本地服务器**

   **方法一：使用 Python（推荐）**
   ```bash
   cd /path/to/m3u8_sss
   python3 -m http.server 8080
   ```

   **方法二：使用 Node.js**
   ```bash
   npm install -g http-server
   http-server -p 8080
   ```

   **方法三：使用 PHP**
   ```bash
   php -S localhost:8080
   ```

3. **访问应用**
   打开浏览器访问：http://localhost:8080/index.html

## 📖 使用指南

### 基本下载流程

1. **输入 M3U8 链接**
   ```
   示例：https://example.com/video/index.m3u8
   测试链接：https://0472.org/m3u8/index.m3u8
   ```

2. **选择下载方式**
   - **原格式下载**：保持 TS 格式
   - **转码为 MP4 下载**：转换为 MP4 格式
   - **特大视频流式下载**：边下载边保存（推荐大文件）

3. **监控下载进度**
   - 绿色：下载完成
   - 红色：下载失败（可点击重试）
   - 灰色：等待下载

### 高级功能

#### 范围下载
```
1. 点击"特定范围下载"
2. 输入起始片段和截止片段
3. 只下载指定范围的视频片段
```

#### 暂停/恢复
```
下载过程中可随时暂停和恢复
自动重试失败的片段
```

#### 强制下载
```
如果部分片段下载失败
可以点击"强制下载现有片段"
下载已成功的部分
```

## 🔧 技术原理

### Service Worker 流式下载

1. **主页面**创建 WritableStream
2. **stream-saver.js** 通过 iframe/popup 加载 **mitm.html**
3. **mitm.html** 注册 **serviceworker.js**
4. 通过 **MessageChannel** 传递数据
5. **Service Worker** 拦截下载请求，返回 ReadableStream
6. 浏览器识别二进制流，触发下载

### AES 解密流程

```javascript
// 检测加密
if (m3u8.indexOf('#EXT-X-KEY') > -1) {
  // 提取加密参数
  method = m3u8.match(/(.*METHOD=([^,\s]+))/)[2]
  uri = m3u8.match(/(.*URI="([^"]+))")/)[2]
  iv = m3u8.match(/(.*IV=([^,\s]+))/)[2]
  
  // 下载密钥并解密
  const key = await fetch(uri)
  const decryptor = new AESDecryptor()
  const decrypted = decryptor.decrypt(data, 0, iv)
}
```

### MP4 转码过程

```javascript
const transmuxer = new muxjs.Transmuxer({
  keepOriginalTimestamps: true,
  duration: videoDuration
})
transmuxer.on('data', segment => {
  // 处理转码后的数据
})
transmuxer.push(tsData)
transmuxer.flush()
```

## 🌐 浏览器兼容性

| 功能 | Chrome | Firefox | Safari | Edge |
|------|--------|---------|--------|------|
| 基本下载 | ✅ | ✅ | ✅ | ✅ |
| 流式下载 | ✅ | ✅ | ❌* | ✅ |
| Service Worker | ✅ | ✅ | ✅ | ✅ |

*Safari 不支持流式下载，会自动降级为 Blob 下载

## ⚠️ 注意事项

1. **HTTPS 要求**：Service Worker 只在 HTTPS 或 localhost 下工作
2. **跨域限制**：部分 M3U8 资源可能存在跨域限制
3. **内存使用**：大文件建议使用流式下载功能
4. **浏览器限制**：某些浏览器可能限制下载文件大小

## 🐛 常见问题

### Q: Service Worker 注册失败
**A:** 确保通过 HTTP(S) 服务器访问，不要直接打开 HTML 文件

### Q: 下载的文件无法播放
**A:** 尝试使用 MP4 转码功能，或检查原始 M3U8 文件是否完整

### Q: 部分片段下载失败
**A:** 点击红色片段进行重试，或使用"强制下载现有片段"

### Q: 大文件下载内存不足
**A:** 使用"特大视频流式下载"功能

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！

## 📄 许可证

本项目仅供学习和研究使用，请遵守相关法律法规和视频网站的使用条款。

---

**⚡ 快速测试**
```bash
# 启动服务器
python3 -m http.server 8080

# 访问应用
open http://localhost:8080/index.html

# 测试链接
https://0472.org/m3u8/index.m3u8
```

🎉 享受使用吧！如有问题欢迎反馈。
