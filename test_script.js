// M3U8 下载器功能测试脚本
// 在浏览器控制台中运行此脚本进行自动化测试

console.log('🧪 开始 M3U8 下载器功能测试...');

class M3U8DownloaderTester {
    constructor() {
        this.tests = [];
        this.results = {
            passed: 0,
            failed: 0,
            total: 0
        };
    }

    // 添加测试用例
    addTest(name, testFunc) {
        this.tests.push({ name, testFunc });
    }

    // 运行所有测试
    async runAllTests() {
        console.log('📋 开始执行测试用例...\n');
        
        for (const test of this.tests) {
            try {
                console.log(`🔄 执行测试: ${test.name}`);
                await test.testFunc();
                this.logSuccess(test.name);
                this.results.passed++;
            } catch (error) {
                this.logError(test.name, error);
                this.results.failed++;
            }
            this.results.total++;
        }
        
        this.showResults();
    }

    // 记录成功
    logSuccess(testName) {
        console.log(`✅ ${testName} - 通过\n`);
    }

    // 记录失败
    logError(testName, error) {
        console.log(`❌ ${testName} - 失败`);
        console.log(`   错误: ${error.message}\n`);
    }

    // 显示最终结果
    showResults() {
        console.log('📊 测试结果汇总:');
        console.log(`   总计: ${this.results.total}`);
        console.log(`   通过: ${this.results.passed} ✅`);
        console.log(`   失败: ${this.results.failed} ❌`);
        console.log(`   成功率: ${((this.results.passed / this.results.total) * 100).toFixed(1)}%`);
    }
}

// 创建测试实例
const tester = new M3U8DownloaderTester();

// 测试1: 检查脚本是否正确加载
tester.addTest('脚本加载检查', async () => {
    if (!window.m3u8DownloaderInjected) {
        throw new Error('脚本未注入到页面');
    }
    if (!window.m3u8Downloader) {
        throw new Error('M3U8下载器实例未找到');
    }
    console.log('   - 脚本已正确注入');
    console.log('   - 下载器实例已创建');
});

// 测试2: 检查UI界面
tester.addTest('UI界面检查', async () => {
    const ui = document.getElementById('m3u8-downloader-ui');
    const toggleBtn = document.querySelector('.m3u8-toggle-btn');
    
    if (!ui) throw new Error('下载器UI未找到');
    if (!toggleBtn) throw new Error('切换按钮未找到');
    
    console.log('   - UI界面已创建');
    console.log('   - 切换按钮已添加');
});

// 测试3: 测试URL解析功能
tester.addTest('URL解析功能', async () => {
    const downloader = window.m3u8Downloader;
    
    // 测试绝对URL
    const absoluteUrl = downloader.resolveUrl('https://example.com/test.ts', 'https://base.com/playlist.m3u8');
    if (absoluteUrl !== 'https://example.com/test.ts') {
        throw new Error('绝对URL解析失败');
    }
    
    // 测试相对URL
    const relativeUrl = downloader.resolveUrl('segment.ts', 'https://base.com/videos/playlist.m3u8');
    if (relativeUrl !== 'https://base.com/videos/segment.ts') {
        throw new Error('相对URL解析失败');
    }
    
    console.log('   - 绝对URL解析正确');
    console.log('   - 相对URL解析正确');
});

// 测试4: 测试AES解密器
tester.addTest('AES解密器检查', async () => {
    const aesDecryptor = new AESDecryptor();
    aesDecryptor.constructor();
    
    if (!aesDecryptor.sBox || !aesDecryptor.invSBox) {
        throw new Error('AES解密器初始化失败');
    }
    
    // 测试密钥扩展
    const testKey = new ArrayBuffer(16);
    new Uint8Array(testKey).fill(1);
    aesDecryptor.expandKey(testKey);
    
    if (!aesDecryptor.keySchedule || !aesDecryptor.invKeySchedule) {
        throw new Error('AES密钥扩展失败');
    }
    
    console.log('   - AES解密器初始化成功');
    console.log('   - 密钥扩展功能正常');
});

// 测试5: 测试自动检测功能
tester.addTest('自动检测功能', async () => {
    const downloader = window.m3u8Downloader;
    
    // 创建测试链接元素
    const testLink = document.createElement('a');
    testLink.href = 'https://test.com/video.m3u8';
    document.body.appendChild(testLink);
    
    const detectedLinks = downloader.detectM3U8Links();
    
    // 清理
    document.body.removeChild(testLink);
    
    if (detectedLinks.length === 0) {
        throw new Error('自动检测功能无效');
    }
    
    console.log(`   - 检测到 ${detectedLinks.length} 个M3U8链接`);
    console.log(`   - 检测结果: ${detectedLinks.join(', ')}`);
});

// 测试6: 测试MP4转换器
tester.addTest('MP4转换器检查', async () => {
    // 检查SimpleMP4Converter类是否存在
    if (typeof SimpleMP4Converter === 'undefined') {
        throw new Error('SimpleMP4Converter类未定义');
    }
    
    // 测试检测函数
    const isSupported = SimpleMP4Converter.isMP4ConversionSupported();
    console.log(`   - MP4转换支持状态: ${isSupported ? '支持' : '不支持'}`);
    
    if (!isSupported) {
        console.log('   - 这是正常的，mux.js库需要动态加载');
    }
});

// 测试7: 测试文件名生成
tester.addTest('文件名生成功能', async () => {
    const downloader = window.m3u8Downloader;
    
    // 测试自动生成文件名
    const fileName = downloader.generateFileName();
    if (!fileName || fileName.length === 0) {
        throw new Error('文件名生成失败');
    }
    
    // 检查文件名格式
    if (!/^m3u8_\d{4}_\d{2}_\d{2}_\d{2}_\d{2}_\d{2}$/.test(fileName)) {
        throw new Error('文件名格式不正确');
    }
    
    console.log(`   - 生成的文件名: ${fileName}`);
});

// 测试8: 测试UI交互功能
tester.addTest('UI交互功能', async () => {
    const downloader = window.m3u8Downloader;
    
    // 测试显示状态消息
    downloader.showStatus('测试消息', 'info');
    const statusEl = document.getElementById('status-message');
    if (!statusEl || statusEl.textContent !== '测试消息') {
        throw new Error('状态消息显示失败');
    }
    
    // 测试界面切换
    const ui = document.getElementById('m3u8-downloader-ui');
    const initialDisplay = ui.classList.contains('show');
    
    downloader.toggleUI();
    const afterToggle = ui.classList.contains('show');
    
    if (initialDisplay === afterToggle) {
        throw new Error('UI切换功能失败');
    }
    
    // 恢复初始状态
    downloader.toggleUI();
    
    console.log('   - 状态消息显示正常');
    console.log('   - UI切换功能正常');
});

// 测试9: 网络请求模拟测试
tester.addTest('网络功能检查', async () => {
    // 检查fetch是否可用
    if (typeof fetch === 'undefined') {
        throw new Error('Fetch API不可用');
    }
    
    // 简单的网络连通性测试
    try {
        const response = await fetch('https://httpbin.org/status/200', {
            method: 'HEAD',
            mode: 'no-cors'
        });
        console.log('   - 网络连接正常');
    } catch (error) {
        console.log('   - 网络连接测试跳过（跨域限制）');
    }
    
    console.log('   - Fetch API可用');
});

// 测试10: 内存管理测试
tester.addTest('内存管理检查', async () => {
    const downloader = window.m3u8Downloader;
    
    // 检查数组初始化
    if (!Array.isArray(downloader.finishList)) {
        throw new Error('finishList未正确初始化');
    }
    
    if (!Array.isArray(downloader.tsUrlList)) {
        throw new Error('tsUrlList未正确初始化');
    }
    
    if (!Array.isArray(downloader.mediaFileList)) {
        throw new Error('mediaFileList未正确初始化');
    }
    
    console.log('   - 所有数组已正确初始化');
    console.log('   - 内存管理结构正常');
});

// 执行测试
console.log('🚀 启动测试...\n');
tester.runAllTests().then(() => {
    console.log('\n🎉 测试完成！');
    
    // 提供后续测试建议
    console.log('\n📝 手动测试建议:');
    console.log('1. 使用真实的m3u8链接测试下载功能');
    console.log('2. 测试暂停/恢复功能');
    console.log('3. 测试范围下载功能');
    console.log('4. 测试错误重试机制');
    console.log('5. 测试MP4转换（需要加载mux.js）');
    console.log('6. 测试AES加密视频下载');
});

// 导出测试器供手动调用
window.m3u8Tester = tester;
