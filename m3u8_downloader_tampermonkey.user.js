// ==UserScript==
// @name         M3U8视频下载器
// @namespace    https://github.com/m3u8-downloader/tampermonkey
// @version      2.0.0
// @description  强大的m3u8视频在线下载工具，支持AES加密、MP4转码、流式下载、断点续传等功能
// @author       M3U8 Downloader Team
// @match        *://*/*
// @grant        none
// @run-at       document-end
// @license      MIT
// @updateURL    https://raw.githubusercontent.com/m3u8-downloader/tampermonkey/main/m3u8_downloader.user.js
// @downloadURL  https://raw.githubusercontent.com/m3u8-downloader/tampermonkey/main/m3u8_downloader.user.js
// ==/UserScript==

(function() {
    'use strict';

    // 检查是否已经注入
    if (window.m3u8DownloaderInjected) {
        return;
    }
    window.m3u8DownloaderInjected = true;

    // ======================== AES 解密器 ========================
    function removePadding(buffer) {
        const outputBytes = buffer.byteLength;
        const paddingBytes = outputBytes && (new DataView(buffer)).getUint8(outputBytes - 1);
        if (paddingBytes) {
            return buffer.slice(0, outputBytes - paddingBytes);
        } else {
            return buffer;
        }
    }

    function AESDecryptor() {
        return {
            constructor() {
                this.rcon = [0x0, 0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
                this.subMix = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)];
                this.invSubMix = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)];
                this.sBox = new Uint32Array(256);
                this.invSBox = new Uint32Array(256);

                // Changes during runtime
                this.key = new Uint32Array(0);

                this.initTable();
            },

            uint8ArrayToUint32Array_(arrayBuffer) {
                let view = new DataView(arrayBuffer);
                let newArray = new Uint32Array(4);
                for (let i = 0; i < 4; i++) {
                    newArray[i] = view.getUint32(i * 4);
                }
                return newArray;
            },

            initTable() {
                let sBox = this.sBox;
                let invSBox = this.invSBox;
                let subMix = this.subMix;
                let subMix0 = subMix[0];
                let subMix1 = subMix[1];
                let subMix2 = subMix[2];
                let subMix3 = subMix[3];
                let invSubMix = this.invSubMix;
                let invSubMix0 = invSubMix[0];
                let invSubMix1 = invSubMix[1];
                let invSubMix2 = invSubMix[2];
                let invSubMix3 = invSubMix[3];

                let d = new Uint32Array(256);
                let x = 0;
                let xi = 0;
                let i = 0;
                for (i = 0; i < 256; i++) {
                    if (i < 128) {
                        d[i] = i << 1;
                    } else {
                        d[i] = (i << 1) ^ 0x11b;
                    }
                }

                for (i = 0; i < 256; i++) {
                    let sx = xi ^ (xi << 1) ^ (xi << 2) ^ (xi << 3) ^ (xi << 4);
                    sx = (sx >>> 8) ^ (sx & 0xff) ^ 0x63;
                    sBox[x] = sx;
                    invSBox[sx] = x;

                    // Compute multiplication
                    let x2 = d[x];
                    let x4 = d[x2];
                    let x8 = d[x4];

                    // Compute sub/invSub bytes, mix columns tables
                    let t = (d[sx] * 0x101) ^ (sx * 0x1010100);
                    subMix0[x] = (t << 24) | (t >>> 8);
                    subMix1[x] = (t << 16) | (t >>> 16);
                    subMix2[x] = (t << 8) | (t >>> 24);
                    subMix3[x] = t;

                    // Compute inv sub bytes, inv mix columns tables
                    t = (x8 * 0x1010101) ^ (x4 * 0x10001) ^ (x2 * 0x101) ^ (x * 0x1010100);
                    invSubMix0[sx] = (t << 24) | (t >>> 8);
                    invSubMix1[sx] = (t << 16) | (t >>> 16);
                    invSubMix2[sx] = (t << 8) | (t >>> 24);
                    invSubMix3[sx] = t;

                    // Compute next counter
                    if (!x) {
                        x = xi = 1;
                    } else {
                        x = x2 ^ d[d[d[x8 ^ x2]]];
                        xi ^= d[d[xi]];
                    }
                }
            },

            expandKey(keyBuffer) {
                // convert keyBuffer to Uint32Array
                let key = this.uint8ArrayToUint32Array_(keyBuffer);
                let sameKey = true;
                let offset = 0;

                while (offset < key.length && sameKey) {
                    sameKey = (key[offset] === this.key[offset]);
                    offset++;
                }

                if (sameKey) {
                    return;
                }

                this.key = key;
                let keySize = this.keySize = key.length;

                if (keySize !== 4 && keySize !== 6 && keySize !== 8) {
                    throw new Error('Invalid aes key size=' + keySize);
                }

                let ksRows = this.ksRows = (keySize + 6 + 1) * 4;
                let ksRow;
                let invKsRow;

                let keySchedule = this.keySchedule = new Uint32Array(ksRows);
                let invKeySchedule = this.invKeySchedule = new Uint32Array(ksRows);
                let sbox = this.sBox;
                let rcon = this.rcon;

                let invSubMix = this.invSubMix;
                let invSubMix0 = invSubMix[0];
                let invSubMix1 = invSubMix[1];
                let invSubMix2 = invSubMix[2];
                let invSubMix3 = invSubMix[3];

                let prev;
                let t;

                for (ksRow = 0; ksRow < ksRows; ksRow++) {
                    if (ksRow < keySize) {
                        prev = keySchedule[ksRow] = key[ksRow];
                        continue;
                    }
                    t = prev;

                    if (ksRow % keySize === 0) {
                        // Rot word
                        t = (t << 8) | (t >>> 24);

                        // Sub word
                        t = (sbox[t >>> 24] << 24) | (sbox[(t >>> 16) & 0xff] << 16) | (sbox[(t >>> 8) & 0xff] << 8) | sbox[t & 0xff];

                        // Mix Rcon
                        t ^= rcon[(ksRow / keySize) | 0] << 24;
                    } else if (keySize > 6 && ksRow % keySize === 4) {
                        // Sub word
                        t = (sbox[t >>> 24] << 24) | (sbox[(t >>> 16) & 0xff] << 16) | (sbox[(t >>> 8) & 0xff] << 8) | sbox[t & 0xff];
                    }

                    keySchedule[ksRow] = prev = (keySchedule[ksRow - keySize] ^ t) >>> 0;
                }

                for (invKsRow = 0; invKsRow < ksRows; invKsRow++) {
                    ksRow = ksRows - invKsRow;
                    if (invKsRow & 3) {
                        t = keySchedule[ksRow];
                    } else {
                        t = keySchedule[ksRow - 4];
                    }

                    if (invKsRow < 4 || ksRow <= 4) {
                        invKeySchedule[invKsRow] = t;
                    } else {
                        invKeySchedule[invKsRow] = invSubMix0[sbox[t >>> 24]] ^ invSubMix1[sbox[(t >>> 16) & 0xff]] ^ invSubMix2[sbox[(t >>> 8) & 0xff]] ^ invSubMix3[sbox[t & 0xff]];
                    }

                    invKeySchedule[invKsRow] = invKeySchedule[invKsRow] >>> 0;
                }
            },

            networkToHostOrderSwap(word) {
                return (word << 24) | ((word & 0xff00) << 8) | ((word & 0xff0000) >> 8) | (word >>> 24);
            },

            decrypt(inputArrayBuffer, offset, aesIV, removePKCS7Padding) {
                let nRounds = this.keySize + 6;
                let invKeySchedule = this.invKeySchedule;
                let invSBOX = this.invSBox;

                let invSubMix = this.invSubMix;
                let invSubMix0 = invSubMix[0];
                let invSubMix1 = invSubMix[1];
                let invSubMix2 = invSubMix[2];
                let invSubMix3 = invSubMix[3];

                let initVector = this.uint8ArrayToUint32Array_(aesIV);
                let initVector0 = initVector[0];
                let initVector1 = initVector[1];
                let initVector2 = initVector[2];
                let initVector3 = initVector[3];

                let inputInt32 = new Int32Array(inputArrayBuffer);
                let outputInt32 = new Int32Array(inputInt32.length);

                let t0, t1, t2, t3;
                let s0, s1, s2, s3;
                let inputWords0, inputWords1, inputWords2, inputWords3;

                let ksRow, i;
                let swapWord = this.networkToHostOrderSwap;

                while (offset < inputInt32.length) {
                    inputWords0 = swapWord(inputInt32[offset]);
                    inputWords1 = swapWord(inputInt32[offset + 1]);
                    inputWords2 = swapWord(inputInt32[offset + 2]);
                    inputWords3 = swapWord(inputInt32[offset + 3]);

                    s0 = inputWords0 ^ invKeySchedule[0];
                    s1 = inputWords3 ^ invKeySchedule[1];
                    s2 = inputWords2 ^ invKeySchedule[2];
                    s3 = inputWords1 ^ invKeySchedule[3];

                    ksRow = 4;

                    // Iterate through the rounds of decryption
                    for (i = 1; i < nRounds; i++) {
                        t0 = invSubMix0[s0 >>> 24] ^ invSubMix1[(s1 >> 16) & 0xff] ^ invSubMix2[(s2 >> 8) & 0xff] ^ invSubMix3[s3 & 0xff] ^ invKeySchedule[ksRow];
                        t1 = invSubMix0[s1 >>> 24] ^ invSubMix1[(s2 >> 16) & 0xff] ^ invSubMix2[(s3 >> 8) & 0xff] ^ invSubMix3[s0 & 0xff] ^ invKeySchedule[ksRow + 1];
                        t2 = invSubMix0[s2 >>> 24] ^ invSubMix1[(s3 >> 16) & 0xff] ^ invSubMix2[(s0 >> 8) & 0xff] ^ invSubMix3[s1 & 0xff] ^ invKeySchedule[ksRow + 2];
                        t3 = invSubMix0[s3 >>> 24] ^ invSubMix1[(s0 >> 16) & 0xff] ^ invSubMix2[(s1 >> 8) & 0xff] ^ invSubMix3[s2 & 0xff] ^ invKeySchedule[ksRow + 3];
                        // Update state
                        s0 = t0;
                        s1 = t1;
                        s2 = t2;
                        s3 = t3;

                        ksRow = ksRow + 4;
                    }

                    // Shift rows, sub bytes, add round key
                    t0 = ((invSBOX[s0 >>> 24] << 24) ^ (invSBOX[(s1 >> 16) & 0xff] << 16) ^ (invSBOX[(s2 >> 8) & 0xff] << 8) ^ invSBOX[s3 & 0xff]) ^ invKeySchedule[ksRow];
                    t1 = ((invSBOX[s1 >>> 24] << 24) ^ (invSBOX[(s2 >> 16) & 0xff] << 16) ^ (invSBOX[(s3 >> 8) & 0xff] << 8) ^ invSBOX[s0 & 0xff]) ^ invKeySchedule[ksRow + 1];
                    t2 = ((invSBOX[s2 >>> 24] << 24) ^ (invSBOX[(s3 >> 16) & 0xff] << 16) ^ (invSBOX[(s0 >> 8) & 0xff] << 8) ^ invSBOX[s1 & 0xff]) ^ invKeySchedule[ksRow + 2];
                    t3 = ((invSBOX[s3 >>> 24] << 24) ^ (invSBOX[(s0 >> 16) & 0xff] << 16) ^ (invSBOX[(s1 >> 8) & 0xff] << 8) ^ invSBOX[s2 & 0xff]) ^ invKeySchedule[ksRow + 3];
                    ksRow = ksRow + 3;

                    // Write
                    outputInt32[offset] = swapWord(t0 ^ initVector0);
                    outputInt32[offset + 1] = swapWord(t3 ^ initVector1);
                    outputInt32[offset + 2] = swapWord(t2 ^ initVector2);
                    outputInt32[offset + 3] = swapWord(t1 ^ initVector3);

                    // reset initVector to last 4 unsigned int
                    initVector0 = inputWords0;
                    initVector1 = inputWords1;
                    initVector2 = inputWords2;
                    initVector3 = inputWords3;

                    offset = offset + 4;
                }

                return removePKCS7Padding ? removePadding(outputInt32.buffer) : outputInt32.buffer;
            },

            destroy() {
                this.key = undefined;
                this.keySize = undefined;
                this.ksRows = undefined;

                this.sBox = undefined;
                this.invSBox = undefined;
                this.subMix = undefined;
                this.invSubMix = undefined;
                this.keySchedule = undefined;
                this.invKeySchedule = undefined;

                this.rcon = undefined;
            },
        }
    }

    // ======================== 加载外部脚本 ========================
    function loadScript(url) {
        return new Promise((resolve, reject) => {
            if (url.includes('mux-mp4') && window.muxjs) {
                resolve();
                return;
            }
            
            const script = document.createElement('script');
            script.src = url;
            script.onload = resolve;
            script.onerror = reject;
            document.head.appendChild(script);
        });
    }

    // ======================== 简化版MP4转换器 ========================
    class SimpleMP4Converter {
        static isMP4ConversionSupported() {
            return typeof window.muxjs !== 'undefined' && window.muxjs.Transmuxer;
        }

        static convertToMP4(data, duration = 0) {
            return new Promise((resolve, reject) => {
                if (!this.isMP4ConversionSupported()) {
                    resolve(data); // 如果不支持MP4转换，直接返回原数据
                    return;
                }

                try {
                    const transmuxer = new window.muxjs.Transmuxer({
                        keepOriginalTimestamps: true,
                        duration: parseInt(duration),
                    });

                    transmuxer.on('data', (segment) => {
                        let convertedData;
                        if (segment.initSegment) {
                            convertedData = new Uint8Array(segment.initSegment.byteLength + segment.data.byteLength);
                            convertedData.set(segment.initSegment, 0);
                            convertedData.set(segment.data, segment.initSegment.byteLength);
                        } else {
                            convertedData = segment.data;
                        }
                        resolve(convertedData.buffer || convertedData);
                    });

                    transmuxer.on('error', reject);
                    transmuxer.push(new Uint8Array(data));
                    transmuxer.flush();
                } catch (error) {
                    reject(error);
                }
            });
        }
    }

    // ======================== M3U8下载器类 ========================
    class M3U8Downloader {
        constructor() {
            this.url = '';
            this.title = '';
            this.isPause = false;
            this.isGetMP4 = false;
            this.durationSecond = 0;
            this.downloading = false;
            this.beginTime = '';
            this.errorNum = 0;
            this.finishNum = 0;
            this.downloadIndex = 0;
            this.finishList = [];
            this.tsUrlList = [];
            this.mediaFileList = [];
            this.maxConcurrentDownloads = 6;
            
            this.rangeDownload = {
                isShowRange: false,
                startSegment: '',
                endSegment: '',
                targetSegment: 1,
            };

            this.aesConf = {
                method: '',
                uri: '',
                iv: '',
                key: '',
                decryptor: null,
                stringToBuffer: function (str) {
                    return new TextEncoder().encode(str);
                },
            };

            // 日志系统
            this.logs = [];
            this.maxLogs = 1000;
            this.logLevels = {
                DEBUG: { name: 'DEBUG', color: '#718096', icon: '🔍' },
                INFO: { name: 'INFO', color: '#4299e1', icon: 'ℹ️' },
                WARN: { name: 'WARN', color: '#f6ad55', icon: '⚠️' },
                ERROR: { name: 'ERROR', color: '#f56565', icon: '❌' },
                SUCCESS: { name: 'SUCCESS', color: '#48bb78', icon: '✅' }
            };

            this.setupUI();
        }

        // 创建用户界面
        setupUI() {
            // 检查是否已经存在界面
            if (document.getElementById('m3u8-downloader-ui')) {
                return;
            }

            // 创建样式
            const style = document.createElement('style');
            style.textContent = `
                #m3u8-downloader-ui {
                    position: fixed;
                    top: 20px;
                    right: 20px;
                    width: 450px;
                    min-width: 350px;
                    max-width: 800px;
                    min-height: 320px;
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    border: none;
                    border-radius: 20px;
                    box-shadow: 0 25px 50px rgba(0,0,0,0.25);
                    z-index: 999999;
                    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
                    font-size: 14px;
                    display: none;
                    backdrop-filter: blur(20px);
                    animation: slideIn 0.3s ease-out;
                    overflow: visible;
                }

                @keyframes slideIn {
                    from {
                        transform: translateX(100%) scale(0.8);
                        opacity: 0;
                    }
                    to {
                        transform: translateX(0) scale(1);
                        opacity: 1;
                    }
                }

                #m3u8-downloader-ui.show {
                    display: block;
                }

                .m3u8-header {
                    background: rgba(255,255,255,0.1);
                    color: white;
                    padding: 16px 20px;
                    border-radius: 20px 20px 0 0;
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    cursor: move;
                    backdrop-filter: blur(10px);
                }

                .m3u8-header h3 {
                    margin: 0;
                    font-size: 18px;
                    font-weight: 700;
                    text-shadow: 0 1px 3px rgba(0,0,0,0.3);
                    display: flex;
                    align-items: center;
                    gap: 8px;
                }

                .m3u8-header h3::before {
                    content: "🎬";
                    font-size: 20px;
                }

                .m3u8-close {
                    background: rgba(255,255,255,0.1);
                    border: none;
                    color: white;
                    cursor: pointer;
                    font-size: 18px;
                    padding: 0;
                    width: 32px;
                    height: 32px;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    border-radius: 50%;
                    transition: all 0.2s ease;
                }

                .m3u8-close:hover {
                    background: rgba(255,255,255,0.2);
                    transform: scale(1.1);
                }

                .m3u8-body {
                    background: rgba(255,255,255,0.95);
                    padding: 20px;
                    border-radius: 0 0 20px 20px;
                    max-height: 600px;
                    overflow-y: auto;
                    overflow-x: visible;
                    backdrop-filter: blur(10px);
                    position: relative;
                }

                .m3u8-input-group {
                    margin-bottom: 18px;
                }

                .m3u8-label {
                    display: block;
                    margin-bottom: 8px;
                    font-weight: 600;
                    color: #2d3748;
                    font-size: 13px;
                    text-transform: uppercase;
                    letter-spacing: 0.5px;
                }

                .m3u8-input {
                    width: 100%;
                    padding: 12px 16px;
                    border: 2px solid #e2e8f0;
                    border-radius: 12px;
                    font-size: 14px;
                    box-sizing: border-box;
                    transition: all 0.2s ease;
                    background: white;
                }

                .m3u8-input:focus {
                    outline: none;
                    border-color: #667eea;
                    box-shadow: 0 0 0 3px rgba(102,126,234,0.1);
                    transform: translateY(-1px);
                }

                .m3u8-button {
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    color: white;
                    border: none;
                    padding: 12px 20px;
                    border-radius: 25px;
                    cursor: pointer;
                    font-size: 14px;
                    font-weight: 600;
                    margin-right: 10px;
                    margin-bottom: 10px;
                    transition: all 0.2s ease;
                    box-shadow: 0 4px 15px rgba(102,126,234,0.3);
                    position: relative;
                    overflow: hidden;
                }

                .m3u8-button::before {
                    content: '';
                    position: absolute;
                    top: 0;
                    left: -100%;
                    width: 100%;
                    height: 100%;
                    background: linear-gradient(90deg, transparent, rgba(255,255,255,0.2), transparent);
                    transition: left 0.5s;
                }

                .m3u8-button:hover::before {
                    left: 100%;
                }

                .m3u8-button:hover {
                    transform: translateY(-2px);
                    box-shadow: 0 6px 20px rgba(102,126,234,0.4);
                }

                .m3u8-button:active {
                    transform: translateY(0);
                }

                .m3u8-button:disabled {
                    background: #a0aec0;
                    cursor: not-allowed;
                    transform: none;
                    box-shadow: none;
                }

                .m3u8-button.secondary {
                    background: linear-gradient(135deg, #718096 0%, #4a5568 100%);
                    box-shadow: 0 4px 15px rgba(113,128,150,0.3);
                }

                .m3u8-button.success {
                    background: linear-gradient(135deg, #48bb78 0%, #38a169 100%);
                    box-shadow: 0 4px 15px rgba(72,187,120,0.3);
                }

                .m3u8-button.danger {
                    background: linear-gradient(135deg, #f56565 0%, #e53e3e 100%);
                    box-shadow: 0 4px 15px rgba(245,101,101,0.3);
                }

                .m3u8-range-inputs {
                    display: flex;
                    gap: 12px;
                    margin-top: 10px;
                }

                .m3u8-range-inputs input {
                    flex: 1;
                }

                .m3u8-progress {
                    margin: 20px 0;
                    padding: 20px;
                    background: linear-gradient(135deg, #f7fafc 0%, #edf2f7 100%);
                    border-radius: 16px;
                    display: none;
                    border: 2px solid #e2e8f0;
                    box-shadow: inset 0 2px 10px rgba(0,0,0,0.05);
                }

                .m3u8-progress.show {
                    display: block;
                    animation: fadeIn 0.3s ease;
                }

                @keyframes fadeIn {
                    from { opacity: 0; transform: translateY(10px); }
                    to { opacity: 1; transform: translateY(0); }
                }

                .m3u8-progress-info {
                    margin-bottom: 15px;
                    color: #4a5568;
                    font-size: 14px;
                    display: grid;
                    grid-template-columns: 1fr 1fr;
                    gap: 10px;
                    font-weight: 500;
                }

                .m3u8-progress-bar {
                    width: 100%;
                    height: 8px;
                    background: #e2e8f0;
                    border-radius: 20px;
                    overflow: hidden;
                    margin: 15px 0;
                    position: relative;
                }

                .m3u8-progress-fill {
                    height: 100%;
                    background: linear-gradient(90deg, #667eea, #764ba2);
                    border-radius: 20px;
                    transition: width 0.3s ease;
                    position: relative;
                    overflow: hidden;
                }

                .m3u8-progress-fill::after {
                    content: '';
                    position: absolute;
                    top: 0;
                    left: 0;
                    right: 0;
                    bottom: 0;
                    background: linear-gradient(90deg, transparent, rgba(255,255,255,0.3), transparent);
                    animation: shimmer 2s infinite;
                }

                @keyframes shimmer {
                    0% { transform: translateX(-100%); }
                    100% { transform: translateX(100%); }
                }

                .m3u8-segments-container {
                    max-height: 200px;
                    overflow-y: auto;
                    border-radius: 12px;
                    background: white;
                    padding: 15px;
                    margin-top: 15px;
                    border: 1px solid #e2e8f0;
                }

                .m3u8-segments-summary {
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    margin-bottom: 10px;
                    font-size: 13px;
                    font-weight: 600;
                    color: #4a5568;
                }

                .m3u8-segments {
                    display: flex;
                    flex-wrap: wrap;
                    gap: 3px;
                    max-height: 150px;
                    overflow-y: auto;
                }

                .m3u8-segments::-webkit-scrollbar {
                    width: 6px;
                }

                .m3u8-segments::-webkit-scrollbar-track {
                    background: #f1f1f1;
                    border-radius: 10px;
                }

                .m3u8-segments::-webkit-scrollbar-thumb {
                    background: #c1c1c1;
                    border-radius: 10px;
                }

                .m3u8-segments::-webkit-scrollbar-thumb:hover {
                    background: #a8a8a8;
                }

                .m3u8-segment {
                    width: 24px;
                    height: 24px;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    border-radius: 6px;
                    font-size: 10px;
                    font-weight: 600;
                    color: white;
                    cursor: help;
                    transition: all 0.2s ease;
                    position: relative;
                }

                .m3u8-segment:hover {
                    transform: scale(1.2);
                    z-index: 10;
                }

                .m3u8-segment.pending {
                    background: #a0aec0;
                }

                .m3u8-segment.downloading {
                    background: #4299e1;
                    animation: pulse 1.5s infinite;
                }

                @keyframes pulse {
                    0%, 100% { opacity: 1; }
                    50% { opacity: 0.6; }
                }

                .m3u8-segment.success {
                    background: #48bb78;
                }

                .m3u8-segment.error {
                    background: #f56565;
                    cursor: pointer;
                    position: relative;
                }

                .m3u8-segment.error:hover {
                    background: #e53e3e;
                    transform: scale(1.3);
                }

                .m3u8-segment.error::after {
                    content: "重试";
                    position: absolute;
                    top: -30px;
                    left: 50%;
                    transform: translateX(-50%);
                    background: #2d3748;
                    color: white;
                    padding: 4px 8px;
                    border-radius: 4px;
                    font-size: 10px;
                    white-space: nowrap;
                    opacity: 0;
                    pointer-events: none;
                    transition: opacity 0.2s;
                }

                .m3u8-segment.error:hover::after {
                    opacity: 1;
                }

                .m3u8-status {
                    margin-top: 15px;
                    padding: 12px 16px;
                    border-radius: 12px;
                    font-size: 14px;
                    font-weight: 500;
                    border-left: 4px solid;
                }

                .m3u8-status.info {
                    background: linear-gradient(135deg, #bee3f8 0%, #90cdf4 100%);
                    color: #2c5282;
                    border-left-color: #4299e1;
                }

                .m3u8-status.success {
                    background: linear-gradient(135deg, #c6f6d5 0%, #9ae6b4 100%);
                    color: #22543d;
                    border-left-color: #48bb78;
                }

                .m3u8-status.error {
                    background: linear-gradient(135deg, #fed7d7 0%, #feb2b2 100%);
                    color: #742a2a;
                    border-left-color: #f56565;
                }

                .m3u8-toggle-btn {
                    position: fixed;
                    top: 20px;
                    right: 20px;
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    color: white;
                    border: none;
                    padding: 16px;
                    border-radius: 50%;
                    cursor: pointer;
                    z-index: 1000000;
                    box-shadow: 0 8px 25px rgba(102,126,234,0.3);
                    font-size: 18px;
                    width: 56px;
                    height: 56px;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    transition: all 0.3s ease;
                    animation: float 3s ease-in-out infinite;
                }

                @keyframes float {
                    0%, 100% { transform: translateY(0px); }
                    50% { transform: translateY(-5px); }
                }

                .m3u8-toggle-btn:hover {
                    transform: scale(1.1) translateY(-2px);
                    box-shadow: 0 12px 35px rgba(102,126,234,0.4);
                }

                .m3u8-large-dataset-info {
                    background: linear-gradient(135deg, #fef5e7 0%, #fed7aa 100%);
                    border: 2px solid #f6ad55;
                    border-radius: 12px;
                    padding: 15px;
                    margin: 15px 0;
                    color: #744210;
                    font-size: 13px;
                    font-weight: 500;
                    display: flex;
                    align-items: center;
                    gap: 10px;
                }

                .m3u8-large-dataset-info::before {
                    content: "⚡";
                    font-size: 16px;
                }

                .m3u8-error-list {
                    max-height: 100px;
                    overflow-y: auto;
                    background: #fff;
                    border: 1px solid #e2e8f0;
                    border-radius: 8px;
                    padding: 10px;
                    margin-top: 10px;
                    font-size: 12px;
                }

                .m3u8-error-item {
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    padding: 5px 0;
                    border-bottom: 1px solid #f7fafc;
                }

                .m3u8-error-item:last-child {
                    border-bottom: none;
                }

                .m3u8-retry-btn {
                    background: #f56565;
                    color: white;
                    border: none;
                    padding: 4px 8px;
                    border-radius: 4px;
                    cursor: pointer;
                    font-size: 10px;
                    font-weight: 600;
                    transition: all 0.2s ease;
                }

                .m3u8-retry-btn:hover {
                    background: #e53e3e;
                    transform: scale(1.05);
                }

                /* 调整大小功能样式 */
                .m3u8-resize-handle {
                    position: absolute;
                    right: 0px;
                    top: 0;
                    bottom: 0;
                    width: 12px;
                    background: linear-gradient(135deg, rgba(255,255,255,0.5) 0%, rgba(255,255,255,0.3) 100%);
                    border-radius: 0 20px 20px 0;
                    cursor: ew-resize;
                    transition: all 0.3s ease;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    z-index: 10001;
                    box-shadow: inset 0 1px 0 rgba(255,255,255,0.7), 0 2px 8px rgba(0,0,0,0.15);
                    opacity: 0.6;
                    user-select: none;
                }

                .m3u8-resize-handle::before {
                    content: '';
                    width: 2px;
                    height: 30px;
                    background: rgba(255,255,255,0.9);
                    border-radius: 1px;
                    box-shadow: 3px 0 0 rgba(255,255,255,0.9);
                    transition: all 0.2s ease;
                }

                .m3u8-resize-handle::after {
                    content: '⟷';
                    position: absolute;
                    color: rgba(255,255,255,0.9);
                    font-size: 10px;
                    font-weight: bold;
                    opacity: 0;
                    transition: opacity 0.2s ease;
                    pointer-events: none;
                    text-shadow: 0 1px 2px rgba(0,0,0,0.3);
                }

                .m3u8-resize-handle:hover {
                    background: linear-gradient(135deg, rgba(255,255,255,0.8) 0%, rgba(255,255,255,0.6) 100%);
                    width: 16px;
                    opacity: 1;
                    box-shadow: inset 0 1px 0 rgba(255,255,255,0.9), 0 3px 12px rgba(0,0,0,0.25);
                }

                .m3u8-resize-handle:hover::after {
                    opacity: 1;
                }

                .m3u8-resize-handle:hover::before {
                    background: rgba(255,255,255,1);
                    box-shadow: 4px 0 0 rgba(255,255,255,1);
                    height: 35px;
                }

                #m3u8-downloader-ui.resizing {
                    user-select: none;
                    transition: none;
                }

                #m3u8-downloader-ui.resizing .m3u8-resize-handle {
                    background: rgba(255,255,255,0.8);
                    width: 12px;
                }

                /* 响应式调整 */
                .m3u8-input {
                    min-width: 200px;
                }

                .m3u8-range-inputs {
                    flex-wrap: wrap;
                }

                .m3u8-segments-container {
                    width: 100%;
                    box-sizing: border-box;
                }

                .m3u8-segments {
                    width: 100%;
                }

                .m3u8-progress-info {
                    grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
                }

                /* 宽度适应 */
                @media (max-width: 400px) {
                    .m3u8-progress-info {
                        grid-template-columns: 1fr 1fr;
                    }
                    
                    .m3u8-range-inputs {
                        flex-direction: column;
                        gap: 8px;
                    }
                }

                /* 日志系统样式 */
                .m3u8-log-container {
                    margin: 15px 0;
                    border-radius: 12px;
                    overflow: hidden;
                    border: 2px solid #e2e8f0;
                    background: white;
                    display: none;
                }

                .m3u8-log-container.show {
                    display: block;
                    animation: fadeIn 0.3s ease;
                }

                .m3u8-log-header {
                    background: linear-gradient(135deg, #4a5568 0%, #2d3748 100%);
                    color: white;
                    padding: 12px 16px;
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    font-size: 13px;
                    font-weight: 600;
                }

                .m3u8-log-controls {
                    display: flex;
                    gap: 8px;
                }

                .m3u8-log-btn {
                    background: rgba(255,255,255,0.1);
                    color: white;
                    border: none;
                    padding: 4px 8px;
                    border-radius: 4px;
                    cursor: pointer;
                    font-size: 11px;
                    font-weight: 500;
                    transition: all 0.2s ease;
                }

                .m3u8-log-btn:hover {
                    background: rgba(255,255,255,0.2);
                }

                .m3u8-log-content {
                    max-height: 200px;
                    overflow-y: auto;
                    padding: 8px;
                    font-family: 'Courier New', monospace;
                    font-size: 11px;
                    line-height: 1.4;
                    background: #f8f9fa;
                }

                .m3u8-log-content::-webkit-scrollbar {
                    width: 6px;
                }

                .m3u8-log-content::-webkit-scrollbar-track {
                    background: #e2e8f0;
                    border-radius: 3px;
                }

                .m3u8-log-content::-webkit-scrollbar-thumb {
                    background: #a0aec0;
                    border-radius: 3px;
                }

                .m3u8-log-item {
                    margin-bottom: 4px;
                    padding: 6px 8px;
                    border-radius: 4px;
                    border-left: 3px solid;
                    display: flex;
                    align-items: flex-start;
                    gap: 8px;
                    word-break: break-all;
                }

                .m3u8-log-item.DEBUG {
                    background: #f7fafc;
                    border-left-color: #718096;
                    color: #4a5568;
                }

                .m3u8-log-item.INFO {
                    background: #ebf8ff;
                    border-left-color: #4299e1;
                    color: #2c5282;
                }

                .m3u8-log-item.WARN {
                    background: #fefcbf;
                    border-left-color: #f6ad55;
                    color: #744210;
                }

                .m3u8-log-item.ERROR {
                    background: #fed7d7;
                    border-left-color: #f56565;
                    color: #742a2a;
                }

                .m3u8-log-item.SUCCESS {
                    background: #c6f6d5;
                    border-left-color: #48bb78;
                    color: #22543d;
                }

                .m3u8-log-time {
                    color: #a0aec0;
                    font-size: 10px;
                    white-space: nowrap;
                    margin-right: 4px;
                }

                .m3u8-log-level {
                    font-weight: 600;
                    margin-right: 4px;
                    min-width: 50px;
                }

                .m3u8-log-message {
                    flex: 1;
                }

                .m3u8-network-info {
                    background: linear-gradient(135deg, #e6fffa 0%, #b2f5ea 100%);
                    border: 2px solid #4fd1c7;
                    border-radius: 12px;
                    padding: 12px;
                    margin: 10px 0;
                    font-size: 12px;
                    color: #234e52;
                }

                .m3u8-network-info h4 {
                    margin: 0 0 8px 0;
                    font-size: 13px;
                    font-weight: 600;
                }

                .m3u8-network-info code {
                    background: rgba(255,255,255,0.7);
                    padding: 2px 4px;
                    border-radius: 3px;
                    font-family: 'Courier New', monospace;
                }
            `;
            document.head.appendChild(style);

            // 创建切换按钮
            const toggleBtn = document.createElement('button');
            toggleBtn.className = 'm3u8-toggle-btn';
            toggleBtn.innerHTML = '📺';
            toggleBtn.title = 'M3U8视频下载器';
            toggleBtn.onclick = () => this.toggleUI();
            document.body.appendChild(toggleBtn);

            // 创建主界面
            const ui = document.createElement('div');
            ui.id = 'm3u8-downloader-ui';
            ui.innerHTML = `
                <div class="m3u8-header">
                    <h3>M3U8视频下载器</h3>
                    <button class="m3u8-close" onclick="document.getElementById('m3u8-downloader-ui').classList.remove('show')">×</button>
                </div>
                <div class="m3u8-body">
                    <div class="m3u8-resize-handle" id="resize-handle" title="拖拽调整宽度"></div>
                    <div class="m3u8-input-group">
                        <label class="m3u8-label">M3U8链接:</label>
                        <input type="text" class="m3u8-input" id="m3u8-url-input" placeholder="请输入m3u8链接">
                    </div>
                    
                    <div class="m3u8-input-group">
                        <button class="m3u8-button" onclick="window.m3u8Downloader.autoDetectM3U8()">自动检测M3U8</button>
                        <button class="m3u8-button secondary" onclick="window.m3u8Downloader.testConnection()">🔗 测试链接</button>
                        <button class="m3u8-button secondary" onclick="window.m3u8Downloader.toggleRangeDownload()">范围下载</button>
                        <button class="m3u8-button secondary" onclick="window.m3u8Downloader.toggleLogs()">📋 日志</button>
                    </div>

                    <div id="range-inputs" style="display: none;">
                        <div class="m3u8-range-inputs">
                            <input type="number" class="m3u8-input" id="start-segment" placeholder="起始片段">
                            <input type="number" class="m3u8-input" id="end-segment" placeholder="结束片段">
                        </div>
                    </div>

                    <div class="m3u8-input-group">
                        <button class="m3u8-button success" onclick="window.m3u8Downloader.startDownload(false)">下载TS格式</button>
                        <button class="m3u8-button success" onclick="window.m3u8Downloader.startDownload(true)">下载MP4格式</button>
                    </div>

                    <div class="m3u8-input-group" id="download-controls" style="display: none;">
                        <button class="m3u8-button secondary" onclick="window.m3u8Downloader.togglePause()">暂停/恢复</button>
                        <button class="m3u8-button danger" onclick="window.m3u8Downloader.stopDownload()">停止下载</button>
                        <button class="m3u8-button" onclick="window.m3u8Downloader.forceDownload()">强制下载已完成片段</button>
                    </div>

                    <div class="m3u8-progress" id="progress-info">
                        <div class="m3u8-progress-info">
                            <div>总片段: <span id="total-segments">0</span></div>
                            <div>已完成: <span id="completed-segments">0</span></div>
                            <div>错误: <span id="error-segments">0</span></div>
                            <div>进度: <span id="progress-percentage">0%</span></div>
                        </div>
                        
                        <div class="m3u8-progress-bar">
                            <div class="m3u8-progress-fill" id="progress-fill" style="width: 0%"></div>
                        </div>

                        <div id="large-dataset-warning" class="m3u8-large-dataset-info" style="display: none;">
                            检测到大量片段，为了性能考虑，只显示部分片段状态。错误片段将单独列出供重试。
                        </div>

                        <div class="m3u8-segments-container" id="segments-container">
                            <div class="m3u8-segments-summary">
                                <span>片段状态</span>
                                <span id="segments-display-info">显示: 0/0</span>
                            </div>
                            <div class="m3u8-segments" id="segments-status"></div>
                        </div>

                        <div id="error-segments-list" style="display: none;">
                            <div class="m3u8-segments-summary">
                                <span>失败片段 (点击重试)</span>
                                <button class="m3u8-button danger" onclick="window.m3u8Downloader.retryAllErrors()" style="padding: 4px 8px; font-size: 11px; margin: 0;">全部重试</button>
                            </div>
                            <div class="m3u8-error-list" id="error-list"></div>
                        </div>
                    </div>

                    <div class="m3u8-log-container" id="log-container">
                        <div class="m3u8-log-header">
                            <span>📋 下载日志</span>
                            <div class="m3u8-log-controls">
                                <button class="m3u8-log-btn" onclick="window.m3u8Downloader.exportLogs()">导出</button>
                                <button class="m3u8-log-btn" onclick="window.m3u8Downloader.clearLogs()">清空</button>
                            </div>
                        </div>
                        <div class="m3u8-log-content" id="log-content"></div>
                    </div>

                    <div class="m3u8-status" id="status-message"></div>
                </div>
            `;
            document.body.appendChild(ui);

            // 使界面可拖拽
            this.makeDraggable(ui.querySelector('.m3u8-header'), ui);
            
            // 添加调整大小功能
            this.makeResizable(ui.querySelector('#resize-handle'), ui);

            // 全局引用
            window.m3u8Downloader = this;
            
            // 初始化日志
            this.log('SUCCESS', '🎬 M3U8下载器已启动！');
            this.log('INFO', '版本: 2.0.0 | 支持AES解密、MP4转码、多码率自动选择、可调整界面宽度');
            this.log('DEBUG', `用户代理: ${navigator.userAgent.substring(0, 100)}...`);
            this.log('DEBUG', `当前页面: ${window.location.href}`);
            this.log('INFO', '💡 提示: 拖拽右侧边缘可调整界面宽度，双击重置为默认大小');
            
            // 显示宽度调整提示
            setTimeout(() => {
                this.showResizeTip();
            }, 2000);
        }

        // 使界面可拖拽
        makeDraggable(handle, element) {
            let isDragging = false;
            let currentX;
            let currentY;
            let initialX;
            let initialY;

            handle.addEventListener('mousedown', dragStart);
            document.addEventListener('mousemove', dragMove);
            document.addEventListener('mouseup', dragEnd);

            function dragStart(e) {
                initialX = e.clientX - element.offsetLeft;
                initialY = e.clientY - element.offsetTop;

                if (e.target === handle || handle.contains(e.target)) {
                    isDragging = true;
                }
            }

            function dragMove(e) {
                if (isDragging) {
                    e.preventDefault();
                    currentX = e.clientX - initialX;
                    currentY = e.clientY - initialY;

                    element.style.left = currentX + "px";
                    element.style.top = currentY + "px";
                }
            }

            function dragEnd(e) {
                isDragging = false;
            }
        }

        // 使界面可调整大小
        makeResizable(handle, element) {
            if (!handle) {
                console.error('拖拽手柄元素未找到');
                return;
            }
            
            console.log('初始化拖拽调整功能', handle, element);
            
            let isResizing = false;
            let startX;
            let startWidth;
            
            const self = this; // 保存this引用
            
            // 页面加载时恢复保存的宽度
            try {
                const savedWidth = localStorage.getItem('m3u8-downloader-width');
                if (savedWidth) {
                    const width = parseInt(savedWidth, 10);
                    if (width >= 350 && width <= 800) {
                        element.style.width = savedWidth;
                        console.log('恢复保存的界面宽度:', savedWidth);
                    }
                }
            } catch (error) {
                console.warn('无法恢复界面宽度设置:', error);
            }
            
            // 鼠标事件
            handle.addEventListener('mousedown', resizeStart, {passive: false});
            document.addEventListener('mousemove', resizeMove, {passive: false});
            document.addEventListener('mouseup', resizeEnd);
            
            // 触摸事件支持（移动端）
            handle.addEventListener('touchstart', touchResizeStart, {passive: false});
            document.addEventListener('touchmove', touchResizeMove, {passive: false});
            document.addEventListener('touchend', resizeEnd);

            function resizeStart(e) {
                console.log('开始拖拽调整宽度');
                isResizing = true;
                startX = e.clientX;
                startWidth = parseInt(document.defaultView.getComputedStyle(element).width, 10);
                element.classList.add('resizing');
                
                // 阻止默认行为和事件冒泡
                e.preventDefault();
                e.stopPropagation();
                
                // 添加临时样式
                document.body.style.cursor = 'ew-resize';
                document.body.style.userSelect = 'none';
                
                // 记录日志
                if (self.log) {
                    self.log('DEBUG', '开始调整界面宽度');
                }
            }

            function touchResizeStart(e) {
                console.log('开始触摸拖拽调整宽度');
                isResizing = true;
                const touch = e.touches[0];
                startX = touch.clientX;
                startWidth = parseInt(document.defaultView.getComputedStyle(element).width, 10);
                element.classList.add('resizing');
                
                e.preventDefault();
                e.stopPropagation();
                
                document.body.style.userSelect = 'none';
            }

            function resizeMove(e) {
                if (!isResizing) return;
                
                e.preventDefault();
                
                const currentX = e.clientX;
                const diffX = currentX - startX;
                performResize(diffX);
            }

            function touchResizeMove(e) {
                if (!isResizing) return;
                
                e.preventDefault();
                
                const touch = e.touches[0];
                const currentX = touch.clientX;
                const diffX = currentX - startX;
                performResize(diffX);
            }

            function performResize(diffX) {
                const newWidth = startWidth + diffX;
                
                // 限制最小和最大宽度
                const minWidth = 350;
                const maxWidth = Math.min(800, window.innerWidth - 40);
                const finalWidth = Math.max(minWidth, Math.min(maxWidth, newWidth));
                
                element.style.width = finalWidth + 'px';
                
                // 更新调整大小手柄的提示文本
                const percentage = Math.round((finalWidth - minWidth) / (maxWidth - minWidth) * 100);
                handle.title = `拖拽调整宽度 (${finalWidth}px, ${percentage}%)`;
                
                // 调整位置以保持右边界位置（如果需要）
                if (element.style.right && !element.style.left) {
                    const rect = element.getBoundingClientRect();
                    const rightEdge = window.innerWidth - rect.right;
                    if (rightEdge < 20) { // 如果太靠近右边缘，保持最小边距
                        element.style.right = '20px';
                    }
                }
            }

            function resizeEnd(e) {
                if (!isResizing) return;
                
                console.log('结束拖拽调整宽度');
                isResizing = false;
                element.classList.remove('resizing');
                
                // 恢复默认样式
                document.body.style.cursor = '';
                document.body.style.userSelect = '';
                
                // 获取最终宽度并记录日志
                const finalWidth = parseInt(element.style.width, 10);
                if (self.log) {
                    self.log('SUCCESS', `界面宽度调整完成: ${finalWidth}px`);
                }
                
                // 重置手柄提示
                handle.title = '拖拽调整宽度';
                
                // 保存宽度设置到localStorage
                try {
                    localStorage.setItem('m3u8-downloader-width', element.style.width);
                    if (self.log) {
                        self.log('DEBUG', '界面宽度设置已保存');
                    }
                } catch (error) {
                    console.warn('无法保存界面宽度设置:', error);
                    if (self.log) {
                        self.log('WARN', '无法保存界面宽度设置');
                    }
                }
            }

            // 双击调整大小手柄重置为默认宽度
            handle.addEventListener('dblclick', function(e) {
                console.log('双击重置宽度');
                e.preventDefault();
                e.stopPropagation();
                
                element.style.width = '450px';
                
                try {
                    localStorage.setItem('m3u8-downloader-width', '450px');
                } catch (error) {
                    console.warn('无法保存默认宽度设置:', error);
                }
                
                if (self.log) {
                    self.log('INFO', '界面宽度已重置为默认值: 450px');
                }
            });

            // 添加调试信息
            handle.addEventListener('mouseover', function() {
                console.log('鼠标悬停在拖拽手柄上');
            });
            
            // 立即设置手柄可见性，确保用户能看到
            handle.style.display = 'flex';
            handle.style.opacity = '0.8';
            
            console.log('拖拽调整功能初始化完成');
        }

        // 显示拖拽提示
        showResizeTip() {
            const handle = document.getElementById('resize-handle');
            if (!handle) {
                console.error('找不到拖拽手柄元素');
                return;
            }
            
            // 创建提示元素
            const tip = document.createElement('div');
            tip.className = 'm3u8-resize-tip';
            tip.innerHTML = '← 拖拽调整宽度';
            tip.style.cssText = `
                position: absolute;
                right: 18px;
                top: 50%;
                transform: translateY(-50%);
                background: rgba(0,0,0,0.8);
                color: white;
                padding: 6px 10px;
                border-radius: 6px;
                font-size: 12px;
                white-space: nowrap;
                z-index: 10002;
                animation: fadeInOut 3s ease-in-out;
                pointer-events: none;
            `;
            
            // 添加动画样式
            if (!document.getElementById('resize-tip-style')) {
                const tipStyle = document.createElement('style');
                tipStyle.id = 'resize-tip-style';
                tipStyle.textContent = `
                    @keyframes fadeInOut {
                        0% { opacity: 0; transform: translateY(-50%) translateX(10px); }
                        20% { opacity: 1; transform: translateY(-50%) translateX(0); }
                        80% { opacity: 1; transform: translateY(-50%) translateX(0); }
                        100% { opacity: 0; transform: translateY(-50%) translateX(10px); }
                    }
                `;
                document.head.appendChild(tipStyle);
            }
            
            handle.parentElement.appendChild(tip);
            
            // 3秒后自动移除
            setTimeout(() => {
                if (tip.parentElement) {
                    tip.parentElement.removeChild(tip);
                }
            }, 3000);
            
            // 让拖拽手柄在提示期间更显眼
            handle.style.opacity = '1';
            handle.style.transform = 'translateY(-50%) scale(1.1)';
            
            setTimeout(() => {
                handle.style.opacity = '0.8';
                handle.style.transform = 'translateY(-50%) scale(1)';
            }, 3000);
            
            console.log('显示拖拽提示完成');
        }

        // 测试拖拽功能
        testResizeFunction() {
            const handle = document.getElementById('resize-handle');
            const ui = document.getElementById('m3u8-downloader-ui');
            
            console.log('测试拖拽功能:');
            console.log('拖拽手柄:', handle);
            console.log('界面元素:', ui);
            console.log('手柄样式:', window.getComputedStyle(handle));
            console.log('界面当前宽度:', ui.style.width || window.getComputedStyle(ui).width);
            
            if (handle) {
                // 模拟拖拽测试
                console.log('模拟拖拽测试...');
                ui.style.width = '600px';
                this.log('INFO', '测试: 界面宽度已调整为 600px');
                
                setTimeout(() => {
                    ui.style.width = '450px';
                    this.log('INFO', '测试: 界面宽度已恢复为 450px');
                }, 2000);
            }
        }

        // 测试Apple M3U8下载
        async testAppleM3U8() {
            const appleUrl = 'https://devstreaming-cdn.apple.com/videos/streaming/examples/bipbop_4x3/bipbop_4x3_variant.m3u8';
            
            this.log('INFO', '🍎 开始测试Apple M3U8下载');
            this.log('DEBUG', `测试URL: ${appleUrl}`);
            
            try {
                // 设置URL并开始下载
                document.getElementById('m3u8-url-input').value = appleUrl;
                this.url = appleUrl;
                
                // 显示状态
                const status = document.getElementById('status-message');
                if (status) {
                    status.innerHTML = '🍎 正在测试Apple M3U8...';
                    status.style.color = '#4CAF50';
                }
                
                // 开始测试
                await this.getM3U8();
                
            } catch (error) {
                this.log('ERROR', `Apple M3U8测试失败: ${error.message}`);
                this.log('DEBUG', `错误详情: ${error.stack || error}`);
                
                // 提供解决建议
                this.log('INFO', '💡 解决建议:');
                this.log('INFO', '1. 确保在支持CORS的环境中运行（如本地页面或允许跨域的网站）');
                this.log('INFO', '2. 尝试使用CORS代理: https://cors-anywhere.herokuapp.com/' + appleUrl);
                this.log('INFO', '3. 在Safari浏览器中测试，Safari对Apple CDN有更好的兼容性');
                this.log('INFO', '4. 检查网络连接和防火墙设置');
                
                const status = document.getElementById('status-message');
                if (status) {
                    status.innerHTML = `❌ Apple M3U8测试失败: ${error.message}`;
                    status.style.color = '#f44336';
                }
            }
        }

        // 切换界面显示
        toggleUI() {
            const ui = document.getElementById('m3u8-downloader-ui');
            ui.classList.toggle('show');
        }

        // ======================== 网络请求增强 ========================
        
        // 获取最佳请求头
        getOptimalHeaders(urlStr = '') {
            const urlObj = urlStr ? new URL(urlStr) : new URL(this.url);
            const baseHeaders = {
                'Accept': 'application/vnd.apple.mpegurl, application/x-mpegurl, application/octet-stream, */*',
                'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
                'Accept-Encoding': 'identity',
                'Cache-Control': 'no-cache',
                'Pragma': 'no-cache',
                'DNT': '1',
                'Sec-Fetch-Dest': 'empty',
                'Sec-Fetch-Mode': 'cors',
                'Sec-Fetch-Site': 'cross-site'
            };

            // 根据域名设置不同的User-Agent和Referer策略
            const domain = urlObj.hostname.toLowerCase();
            
            if (domain.includes('devstreaming-cdn.apple.com')) {
                // Apple CDN - 需要Safari风格的请求头
                return {
                    ...baseHeaders,
                    'Accept': 'application/x-mpegURL, video/mp2t, application/vnd.apple.mpegurl, */*',
                    'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15',
                    'Accept-Encoding': 'identity',
                    'Connection': 'keep-alive',
                    'Sec-Fetch-Dest': 'empty',
                    'Sec-Fetch-Mode': 'cors',
                    'Sec-Fetch-Site': 'cross-site'
                };
            } else if (domain.includes('akamai') || domain.includes('bitdash')) {
                // Akamai CDN 通常需要更严格的请求头
                return {
                    ...baseHeaders,
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                    'Referer': `https://${urlObj.hostname}/`,
                    'Origin': `https://${urlObj.hostname}`,
                    'Sec-Ch-Ua': '"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"',
                    'Sec-Ch-Ua-Mobile': '?0',
                    'Sec-Ch-Ua-Platform': '"Windows"'
                };
            } else if (domain.includes('m3u8') || domain.includes('hls')) {
                // 针对M3U8专用CDN
                return {
                    ...baseHeaders,
                    'User-Agent': 'VLC/3.0.16 LibVLC/3.0.16',
                    'Referer': window.location.href,
                };
            } else {
                // 通用策略
                return {
                    ...baseHeaders,
                    'User-Agent': navigator.userAgent,
                    'Referer': window.location.href,
                };
            }
        }

        // 带重试的fetch方法
        async fetchWithRetry(url, options = {}, maxRetries = 3) {
            const strategies = [
                // 策略1：使用当前页面作为Referer
                () => ({
                    ...options,
                    headers: {
                        ...this.getOptimalHeaders(url),
                        'Referer': window.location.href
                    }
                }),
                // 策略2：使用目标域名作为Referer  
                () => {
                    const urlObj = new URL(url);
                    return {
                        ...options,
                        headers: {
                            ...this.getOptimalHeaders(url),
                            'Referer': `https://${urlObj.hostname}/`,
                            'Origin': `https://${urlObj.hostname}`
                        }
                    };
                },
                // 策略3：模拟视频播放器请求
                () => ({
                    ...options,
                    headers: {
                        ...this.getOptimalHeaders(url),
                        'User-Agent': 'VLC/3.0.16 LibVLC/3.0.16',
                        'Referer': undefined,
                        'Origin': undefined
                    }
                }),
                // 策略4：最简请求头
                () => ({
                    ...options,
                    headers: {
                        'Accept': '*/*',
                        'User-Agent': navigator.userAgent
                    }
                })
            ];

            let lastError = null;
            
            for (let i = 0; i < Math.min(strategies.length, maxRetries); i++) {
                try {
                    const strategy = strategies[i];
                    const requestOptions = strategy();
                    
                    this.log('DEBUG', `尝试请求策略 ${i + 1}/${strategies.length}`, 
                        `User-Agent: ${requestOptions.headers['User-Agent']?.substring(0, 50)}...\nReferer: ${requestOptions.headers['Referer'] || '未设置'}`);
                    
                    const response = await fetch(url, requestOptions);
                    
                    if (response.ok) {
                        this.log('SUCCESS', `请求策略 ${i + 1} 成功`);
                        return response;
                    } else {
                        this.log('WARN', `请求策略 ${i + 1} 失败: HTTP ${response.status}`, response.statusText);
                        lastError = new Error(`HTTP ${response.status}: ${response.statusText}`);
                        
                        // 对于403错误，给出特殊建议
                        if (response.status === 403) {
                            this.handle403Error(url, i + 1);
                        }
                        
                        // 如果不是最后一次尝试，继续下一个策略
                        if (i < strategies.length - 1) {
                            await new Promise(resolve => setTimeout(resolve, 1000 * (i + 1))); // 递增延迟
                            continue;
                        }
                    }
                } catch (error) {
                    this.log('ERROR', `请求策略 ${i + 1} 出错`, error.message);
                    lastError = error;
                    
                    if (i < strategies.length - 1) {
                        await new Promise(resolve => setTimeout(resolve, 1000 * (i + 1)));
                    }
                }
            }
            
            throw lastError || new Error('所有请求策略都失败了');
        }

        // 处理403错误的特殊建议
        handle403Error(url, attemptNumber) {
            const urlObj = new URL(url);
            
            if (attemptNumber === 1) {
                this.log('ERROR', '🚫 遇到HTTP 403 Forbidden错误');
                this.log('INFO', '💡 可能的原因：');
                this.log('INFO', '   1️⃣ 防盗链保护 - 服务器检查请求来源');
                this.log('INFO', '   2️⃣ User-Agent限制 - 只允许特定客户端访问'); 
                this.log('INFO', '   3️⃣ 地理位置限制 - IP地址被屏蔽');
                this.log('INFO', '   4️⃣ 需要认证 - 可能需要登录或特殊权限');
                this.log('INFO', '   5️⃣ 时效性限制 - 链接可能已过期');
                
                this.log('INFO', '🔧 推荐解决方案：');
                
                if (urlObj.hostname.includes('akamai')) {
                    this.log('INFO', '   🎯 检测到Akamai CDN，这通常有严格的访问控制');
                    this.log('INFO', '   💻 建议在视频播放页面直接运行脚本');
                    this.log('INFO', '   🌐 或者尝试在视频网站的开发者工具中找到真实的M3U8链接');
                }
                
                this.log('INFO', '   📺 方法1: 在包含该视频的网页上直接运行脚本');
                this.log('INFO', '   🔄 方法2: 使用CORS代理服务'); 
                this.log('INFO', '   🛠️ 方法3: 在浏览器开发者工具的Network标签中找到真实链接');
                this.log('INFO', '   🎬 方法4: 使用专业的M3U8下载工具');
                
                // 显示网络信息提示
                this.showNetworkTroubleshootingInfo();
            }
        }

        // 显示网络故障排除信息
        showNetworkTroubleshootingInfo() {
            const statusEl = document.getElementById('status-message');
            if (statusEl) {
                statusEl.innerHTML = `
                    <div class="m3u8-network-info">
                        <h4>🚫 HTTP 403 访问被拒绝</h4>
                        <p><strong>常见解决方案：</strong></p>
                        <p>1. <strong>在视频页面运行：</strong>直接在播放该视频的网页上运行此脚本</p>
                        <p>2. <strong>查找真实链接：</strong>在视频页面按F12，查看Network标签中的 <code>.m3u8</code> 请求</p>
                        <p>3. <strong>使用代理：</strong>某些CDN可能需要特定的访问方式</p>
                        <p>4. <strong>检查地区限制：</strong>内容可能仅在特定地区可用</p>
                        <p>5. <strong>CORS代理：</strong>可尝试在链接前添加代理前缀：</p>
                        <div style="margin: 8px 0; font-family: monospace; font-size: 12px;">
                            <div style="margin: 4px 0;">
                                <button onclick="navigator.clipboard.writeText('https://cors-anywhere.herokuapp.com/'); this.textContent='已复制!';" 
                                        style="font-size:10px;padding:2px 4px;margin-right:4px;">复制</button>
                                <code>https://cors-anywhere.herokuapp.com/</code>
                            </div>
                            <div style="margin: 4px 0;">
                                <button onclick="navigator.clipboard.writeText('https://api.allorigins.win/raw?url='); this.textContent='已复制!';" 
                                        style="font-size:10px;padding:2px 4px;margin-right:4px;">复制</button>
                                <code>https://api.allorigins.win/raw?url=</code>
                            </div>
                        </div>
                        <p><em>💡 提示：点击"📋 日志"查看详细的错误分析和解决建议</em></p>
                    </div>
                `;
                statusEl.className = 'm3u8-status error';
            }
        }

        // ======================== 日志系统 ========================
        
        // 记录日志
        log(level, message, data = null) {
            const timestamp = new Date().toLocaleTimeString();
            const logEntry = {
                timestamp,
                level,
                message,
                data
            };
            
            this.logs.push(logEntry);
            
            // 限制日志数量
            if (this.logs.length > this.maxLogs) {
                this.logs = this.logs.slice(-this.maxLogs);
            }
            
            // 控制台输出
            const consoleMethod = level === 'ERROR' ? 'error' : 
                                  level === 'WARN' ? 'warn' : 
                                  level === 'SUCCESS' ? 'info' : 'log';
            console[consoleMethod](`[M3U8下载器] ${message}`, data || '');
            
            // 更新UI
            this.updateLogDisplay();
        }

        // 更新日志显示
        updateLogDisplay() {
            const logContent = document.getElementById('log-content');
            if (!logContent) return;

            // 只显示最后50条日志
            const recentLogs = this.logs.slice(-50);
            logContent.innerHTML = '';
            
            recentLogs.forEach(log => {
                const logItem = document.createElement('div');
                logItem.className = `m3u8-log-item ${log.level}`;
                
                const levelInfo = this.logLevels[log.level] || this.logLevels.INFO;
                
                logItem.innerHTML = `
                    <span class="m3u8-log-time">${log.timestamp}</span>
                    <span class="m3u8-log-level" style="color: ${levelInfo.color};">
                        ${levelInfo.icon} ${levelInfo.name}
                    </span>
                    <span class="m3u8-log-message">${log.message}</span>
                `;
                
                if (log.data) {
                    const dataEl = document.createElement('div');
                    dataEl.style.marginTop = '4px';
                    dataEl.style.fontSize = '10px';
                    dataEl.style.opacity = '0.8';
                    dataEl.style.fontFamily = 'Courier New, monospace';
                    dataEl.textContent = typeof log.data === 'string' ? log.data : JSON.stringify(log.data, null, 2);
                    logItem.appendChild(dataEl);
                }
                
                logContent.appendChild(logItem);
            });
            
            // 自动滚动到底部
            logContent.scrollTop = logContent.scrollHeight;
        }

        // 切换日志显示
        toggleLogs() {
            const logContainer = document.getElementById('log-container');
            logContainer.classList.toggle('show');
            
            if (logContainer.classList.contains('show')) {
                this.log('INFO', '日志面板已打开');
            }
        }

        // 清空日志
        clearLogs() {
            this.logs = [];
            this.updateLogDisplay();
            this.log('INFO', '日志已清空');
        }

        // 导出日志
        exportLogs() {
            if (this.logs.length === 0) {
                this.showStatus('没有日志可导出', 'error');
                return;
            }

            const logText = this.logs.map(log => {
                let line = `[${log.timestamp}] [${log.level}] ${log.message}`;
                if (log.data) {
                    line += '\n' + (typeof log.data === 'string' ? log.data : JSON.stringify(log.data, null, 2));
                }
                return line;
            }).join('\n');

            const blob = new Blob([logText], { type: 'text/plain;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            
            const link = document.createElement('a');
            link.href = url;
            link.download = `m3u8_downloader_logs_${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.txt`;
            link.style.display = 'none';
            
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            
            URL.revokeObjectURL(url);
            
            this.log('SUCCESS', `日志已导出，共 ${this.logs.length} 条记录`);
        }

        // 显示状态消息
        showStatus(message, type = 'info') {
            const statusEl = document.getElementById('status-message');
            statusEl.textContent = message;
            statusEl.className = `m3u8-status ${type}`;
        }

        // 更新进度信息
        updateProgress() {
            const totalSegments = this.rangeDownload.targetSegment;
            const percentage = totalSegments > 0 ? (this.finishNum / totalSegments * 100).toFixed(2) : 0;

            // 更新基本信息
            document.getElementById('total-segments').textContent = totalSegments;
            document.getElementById('completed-segments').textContent = this.finishNum;
            document.getElementById('error-segments').textContent = this.errorNum;
            document.getElementById('progress-percentage').textContent = percentage + '%';

            // 更新进度条
            const progressFill = document.getElementById('progress-fill');
            if (progressFill) {
                progressFill.style.width = percentage + '%';
            }

            // 检查是否是大数据集（超过500个片段）
            const isLargeDataset = totalSegments > 500;
            const largeDatasetWarning = document.getElementById('large-dataset-warning');
            const segmentsContainer = document.getElementById('segments-status');
            const errorList = document.getElementById('error-list');
            const errorSegmentsList = document.getElementById('error-segments-list');

            if (isLargeDataset) {
                largeDatasetWarning.style.display = 'block';
                this.updateLargeDatasetProgress();
            } else {
                largeDatasetWarning.style.display = 'none';
                this.updateNormalProgress();
            }

            // 更新错误列表
            this.updateErrorList();
        }

        // 更新普通数据集进度（<=500个片段）
        updateNormalProgress() {
            const segmentsContainer = document.getElementById('segments-status');
            const segmentsDisplayInfo = document.getElementById('segments-display-info');
            
            segmentsContainer.innerHTML = '';
            
            const startIndex = this.rangeDownload.startSegment - 1;
            const endIndex = this.rangeDownload.endSegment;
            
            for (let i = startIndex; i < endIndex; i++) {
                const item = this.finishList[i];
                if (!item) continue;

                const segment = document.createElement('div');
                segment.className = `m3u8-segment ${item.status || 'pending'}`;
                segment.textContent = i + 1;
                segment.title = `片段 ${i + 1}: ${item.title || ''}`;
                
                if (item.status === 'error') {
                    segment.onclick = () => this.retry(i);
                    segment.title += ' - 点击重试';
                }
                
                segmentsContainer.appendChild(segment);
            }

            segmentsDisplayInfo.textContent = `显示: ${this.rangeDownload.targetSegment}/${this.rangeDownload.targetSegment}`;
        }

        // 更新大数据集进度（>500个片段）
        updateLargeDatasetProgress() {
            const segmentsContainer = document.getElementById('segments-status');
            const segmentsDisplayInfo = document.getElementById('segments-display-info');
            
            segmentsContainer.innerHTML = '';
            
            // 只显示前100个和最后50个片段，以及正在下载的片段
            const startIndex = this.rangeDownload.startSegment - 1;
            const endIndex = this.rangeDownload.endSegment;
            const totalSegments = this.rangeDownload.targetSegment;
            
            const displayFirst = Math.min(100, totalSegments);
            const displayLast = Math.min(50, totalSegments - displayFirst);
            
            // 显示前100个
            for (let i = startIndex; i < startIndex + displayFirst; i++) {
                if (i >= endIndex) break;
                this.createSegmentElement(i, segmentsContainer);
            }
            
            // 如果片段数量很多，添加省略号
            if (totalSegments > displayFirst + displayLast) {
                const ellipsis = document.createElement('div');
                ellipsis.className = 'm3u8-segment';
                ellipsis.style.background = '#e2e8f0';
                ellipsis.style.color = '#718096';
                ellipsis.textContent = '...';
                ellipsis.title = `省略了 ${totalSegments - displayFirst - displayLast} 个片段`;
                segmentsContainer.appendChild(ellipsis);
            }
            
            // 显示最后50个
            if (displayLast > 0 && totalSegments > displayFirst) {
                const lastStartIndex = Math.max(startIndex + displayFirst, endIndex - displayLast);
                for (let i = lastStartIndex; i < endIndex; i++) {
                    this.createSegmentElement(i, segmentsContainer);
                }
            }

            segmentsDisplayInfo.textContent = `显示: ${Math.min(displayFirst + displayLast, totalSegments)}/${totalSegments}`;
        }

        // 创建片段元素
        createSegmentElement(index, container) {
            const item = this.finishList[index];
            if (!item) return;

            const segment = document.createElement('div');
            segment.className = `m3u8-segment ${item.status || 'pending'}`;
            segment.textContent = index + 1;
            segment.title = `片段 ${index + 1}: ${item.title || ''}`;
            
            if (item.status === 'error') {
                segment.onclick = () => this.retry(index);
                segment.title += ' - 点击重试';
            }
            
            container.appendChild(segment);
        }

        // 更新错误列表
        updateErrorList() {
            const errorList = document.getElementById('error-list');
            const errorSegmentsList = document.getElementById('error-segments-list');
            
            if (!errorList || !errorSegmentsList) return;

            const errorSegments = [];
            for (let i = 0; i < this.finishList.length; i++) {
                const item = this.finishList[i];
                if (item && item.status === 'error') {
                    errorSegments.push({ index: i, item: item });
                }
            }

            if (errorSegments.length > 0) {
                errorSegmentsList.style.display = 'block';
                errorList.innerHTML = '';
                
                errorSegments.forEach(({ index, item }) => {
                    const errorItem = document.createElement('div');
                    errorItem.className = 'm3u8-error-item';
                    errorItem.innerHTML = `
                        <span>片段 ${index + 1}</span>
                        <button class="m3u8-retry-btn" onclick="window.m3u8Downloader.retry(${index})">重试</button>
                    `;
                    errorList.appendChild(errorItem);
                });
            } else {
                errorSegmentsList.style.display = 'none';
            }
        }

        // 自动检测M3U8链接
        autoDetectM3U8() {
            this.log('INFO', '开始自动检测M3U8链接...');
            const m3u8Links = this.detectM3U8Links();
            
            if (m3u8Links.length > 0) {
                document.getElementById('m3u8-url-input').value = m3u8Links[0];
                this.log('SUCCESS', `检测到 ${m3u8Links.length} 个M3U8链接`);
                
                // 记录前3个链接用于调试
                m3u8Links.slice(0, 3).forEach((link, index) => {
                    this.log('DEBUG', `链接 ${index + 1}: ${link}`);
                });
                
                if (m3u8Links.length > 3) {
                    this.log('DEBUG', `... 还有 ${m3u8Links.length - 3} 个链接未显示`);
                }
                
                this.showStatus(`检测到 ${m3u8Links.length} 个M3U8链接，已自动填入第一个`, 'success');
                
                if (m3u8Links.length > 1) {
                    console.log('检测到的所有M3U8链接:', m3u8Links);
                }
            } else {
                this.log('WARN', '未检测到M3U8链接');
                this.log('INFO', '建议: 1) 确保页面已加载视频 2) 手动查看网络请求 3) 直接输入M3U8链接');
                this.showStatus('未检测到M3U8链接', 'error');
            }
        }

        // 检测页面中的M3U8链接
        detectM3U8Links() {
            const links = new Set();
            
            // 检查网络请求（如果可能）
            if (typeof PerformanceObserver !== 'undefined') {
                const entries = performance.getEntriesByType('resource');
                entries.forEach(entry => {
                    if (entry.name.includes('.m3u8')) {
                        links.add(entry.name);
                    }
                });
            }

            // 检查页面中的链接
            document.querySelectorAll('a[href*=".m3u8"], source[src*=".m3u8"], video source[src*=".m3u8"]').forEach(el => {
                const url = el.href || el.src;
                if (url) links.add(url);
            });

            // 检查页面文本中的链接
            const textNodes = this.getTextNodes(document.body);
            const m3u8Regex = /https?:\/\/[^\s]+\.m3u8[^\s]*/gi;
            textNodes.forEach(node => {
                const matches = node.textContent.match(m3u8Regex);
                if (matches) {
                    matches.forEach(match => links.add(match));
                }
            });

            return Array.from(links);
        }

        // 获取文本节点
        getTextNodes(element) {
            const textNodes = [];
            const walker = document.createTreeWalker(
                element,
                NodeFilter.SHOW_TEXT,
                null,
                false
            );
            
            let node;
            while (node = walker.nextNode()) {
                textNodes.push(node);
            }
            
            return textNodes;
        }

        // 测试链接连通性
        async testConnection() {
            const urlInput = document.getElementById('m3u8-url-input');
            const testUrl = urlInput.value.trim();
            
            if (!testUrl) {
                this.log('ERROR', '请先输入M3U8链接');
                this.showStatus('请先输入M3U8链接', 'error');
                return;
            }
            
            this.log('INFO', '🔗 开始测试链接连通性...');
            this.showStatus('正在测试链接...', 'info');
            
            try {
                const startTime = Date.now();
                const response = await this.fetchWithRetry(testUrl, {
                    method: 'HEAD', // 只获取头信息，不下载内容
                    headers: this.getOptimalHeaders(testUrl)
                }, 4); // 测试时尝试所有策略
                
                const testTime = Date.now() - startTime;
                
                this.log('SUCCESS', '✅ 链接测试成功！');
                this.log('INFO', `响应状态: ${response.status} ${response.statusText}`);
                this.log('INFO', `测试耗时: ${testTime}ms`);
                this.log('DEBUG', `Content-Type: ${response.headers.get('content-type') || '未知'}`);
                this.log('DEBUG', `Content-Length: ${response.headers.get('content-length') || '未知'}`);
                this.log('DEBUG', `Server: ${response.headers.get('server') || '未知'}`);
                
                this.showStatus(`链接测试成功 (${testTime}ms)`, 'success');
                
                // 如果是HEAD请求不支持，尝试GET请求获取部分内容
                if (response.status === 405) {
                    this.log('INFO', 'HEAD请求不支持，尝试GET请求测试...');
                    await this.testWithPartialContent(testUrl);
                }
                
            } catch (error) {
                this.log('ERROR', '❌ 链接测试失败', error.message);
                this.showStatus(`链接测试失败: ${error.message}`, 'error');
                
                // 如果是403错误，提供详细建议
                if (error.message.includes('403')) {
                    this.handle403Error(testUrl, 1);
                }
            }
        }

        // 使用部分内容测试链接
        async testWithPartialContent(url) {
            try {
                const response = await this.fetchWithRetry(url, {
                    method: 'GET',
                    headers: {
                        ...this.getOptimalHeaders(url),
                        'Range': 'bytes=0-1023' // 只获取前1KB内容
                    }
                }, 2);
                
                const partialContent = await response.text();
                this.log('SUCCESS', '✅ 部分内容获取成功');
                this.log('DEBUG', '内容预览', partialContent.substring(0, 200) + '...');
                
                // 简单验证是否为M3U8格式
                if (partialContent.includes('#EXTM3U') || partialContent.includes('#EXT-X-VERSION')) {
                    this.log('SUCCESS', '✅ 检测到有效的M3U8格式');
                    this.showStatus('链接有效，格式正确！', 'success');
                } else {
                    this.log('WARN', '⚠️ 链接可访问，但可能不是有效的M3U8格式');
                    this.showStatus('链接可访问，但格式可能不正确', 'error');
                }
                
            } catch (error) {
                this.log('WARN', '部分内容获取失败，但基础连接可能正常', error.message);
            }
        }

        // 切换范围下载
        toggleRangeDownload() {
            const rangeInputs = document.getElementById('range-inputs');
            this.rangeDownload.isShowRange = !this.rangeDownload.isShowRange;
            rangeInputs.style.display = this.rangeDownload.isShowRange ? 'block' : 'none';
        }

        // 开始下载
        async startDownload(isMP4 = false) {
            const urlInput = document.getElementById('m3u8-url-input');
            this.url = urlInput.value.trim();
            
            this.log('INFO', '=== 开始下载任务 ===');
            this.log('INFO', `目标格式: ${isMP4 ? 'MP4' : 'TS'}`);
            this.log('DEBUG', `M3U8 URL: ${this.url}`);
            
            if (!this.url) {
                this.log('ERROR', '未输入M3U8链接');
                this.showStatus('请输入M3U8链接', 'error');
                return;
            }

            if (!this.url.toLowerCase().includes('m3u8')) {
                this.log('ERROR', `链接格式不正确: ${this.url}`);
                this.showStatus('链接格式不正确，请输入正确的M3U8链接', 'error');
                return;
            }

            if (this.downloading) {
                this.log('WARN', '已有下载任务在进行中');
                this.showStatus('正在下载中，请稍后', 'error');
                return;
            }

            // 检测网络环境
            this.detectNetworkEnvironment();

            this.isGetMP4 = isMP4;
            this.beginTime = new Date();
            this.showStatus('正在解析M3U8文件...', 'info');

            // 如果需要MP4转换，先加载mux.js
            if (isMP4 && !SimpleMP4Converter.isMP4ConversionSupported()) {
                try {
                    this.log('INFO', '开始加载MP4转换库...');
                    await loadScript('https://unpkg.com/mux.js@6.0.1/dist/mux.min.js');
                    this.log('SUCCESS', 'MP4转换库加载完成');
                    this.showStatus('MP4转换库加载完成，继续解析M3U8...', 'info');
                } catch (error) {
                    this.log('WARN', 'MP4转换库加载失败，将下载TS格式', error.message);
                    console.warn('无法加载MP4转换库，将下载为TS格式');
                    this.isGetMP4 = false;
                }
            }

            try {
                await this.getM3U8();
            } catch (error) {
                this.log('ERROR', '下载失败', error.message);
                this.showStatus('下载失败: ' + error.message, 'error');
                this.downloading = false;
            }
        }

        // 检测网络环境
        detectNetworkEnvironment() {
            const urlObj = new URL(this.url);
            const currentDomain = window.location.hostname;
            
            this.log('DEBUG', `当前页面域名: ${currentDomain}`);
            this.log('DEBUG', `M3U8域名: ${urlObj.hostname}`);
            
            // 检测CORS风险
            if (urlObj.hostname !== currentDomain && !urlObj.hostname.includes('localhost')) {
                this.log('WARN', '检测到跨域请求，可能遇到CORS问题');
                this.log('INFO', '建议: 1) 使用CORS代理 2) 在视频页面直接运行脚本 3) 检查浏览器CORS策略');
            }

            // 检测协议
            if (urlObj.protocol === 'https:' && window.location.protocol === 'http:') {
                this.log('WARN', '混合内容警告：HTTPS资源在HTTP页面中可能被阻止');
            }
        }

        // 解析M3U8文件
        async getM3U8() {
            this.log('INFO', '开始获取M3U8文件...');
            
            try {
                const startTime = Date.now();
                this.log('DEBUG', `发送请求: ${this.url}`);
                
                // 尝试多种请求头组合来绕过防盗链
                const response = await this.fetchWithRetry(this.url, {
                    method: 'GET',
                    headers: this.getOptimalHeaders(),
                    mode: 'cors',
                    credentials: 'omit'
                });
                
                const fetchTime = Date.now() - startTime;
                this.log('DEBUG', `请求耗时: ${fetchTime}ms`);
                this.log('DEBUG', `响应状态: ${response.status} ${response.statusText}`);
                this.log('DEBUG', `Content-Type: ${response.headers.get('content-type') || '未知'}`);
                
                if (!response.ok) {
                    const error = `HTTP ${response.status}: ${response.statusText}`;
                    this.log('ERROR', `M3U8文件获取失败: ${error}`);
                    throw new Error(`无法获取M3U8文件 - ${error}`);
                }
                
                const m3u8Text = await response.text();
                const textLength = m3u8Text.length;
                this.log('SUCCESS', `M3U8文件获取成功，大小: ${textLength} 字符`);
                this.log('DEBUG', 'M3U8内容预览', m3u8Text.substring(0, 200) + (textLength > 200 ? '...' : ''));
                
                await this.parseM3U8(m3u8Text);
            } catch (error) {
                if (error.name === 'TypeError' && error.message.includes('Failed to fetch')) {
                    this.log('ERROR', 'CORS错误或网络问题', '可能的原因: 1) 跨域请求被阻止 2) 网络连接问题 3) URL无效');
                } else {
                    this.log('ERROR', '获取M3U8文件时出错', error.message);
                }
                throw new Error('解析M3U8文件失败: ' + error.message);
            }
        }

        // 解析M3U8内容
        async parseM3U8(m3u8Str) {
            this.log('INFO', '开始解析M3U8内容...');
            this.tsUrlList = [];
            this.finishList = [];
            this.durationSecond = 0;

            const lines = m3u8Str.split('\n');
            this.log('DEBUG', `M3U8总行数: ${lines.length}`);

            // 检查是否为多码率M3U8（Master Playlist）
            const isMasterPlaylist = this.checkMasterPlaylist(lines);
            
            if (isMasterPlaylist) {
                this.log('WARN', '检测到多码率M3U8文件，正在解析...');
                await this.handleMasterPlaylist(lines);
                return;
            }

            this.log('INFO', '解析媒体片段列表...');

            let segmentCount = 0;
            let hasEncryption = false;
            
            // 提取视频片段URL
            for (const line of lines) {
                const trimmedLine = line.trim();
                
                // 检查加密信息
                if (trimmedLine.startsWith('#EXT-X-KEY')) {
                    hasEncryption = true;
                    this.log('INFO', '检测到AES加密', trimmedLine);
                }
                
                // 提取非注释行的URL
                if (trimmedLine && !trimmedLine.startsWith('#')) {
                    const segmentUrl = this.resolveUrl(trimmedLine, this.url);
                    this.tsUrlList.push(segmentUrl);
                    this.finishList.push({
                        title: trimmedLine,
                        status: 'pending'
                    });
                    segmentCount++;
                    
                    if (segmentCount <= 3) { // 只记录前3个片段用于调试
                        this.log('DEBUG', `片段 ${segmentCount}: ${segmentUrl}`);
                    }
                }
                
                // 计算总时长（用于MP4转换）
                if (trimmedLine.toUpperCase().startsWith('#EXTINF:')) {
                    const durationMatch = trimmedLine.match(/^#EXTINF:([0-9.]+)/);
                    if (durationMatch) {
                        const duration = parseFloat(durationMatch[1]);
                        if (!isNaN(duration)) {
                            this.durationSecond += duration;
                        }
                    }
                }
            }

            this.log('SUCCESS', `解析完成! 找到 ${segmentCount} 个视频片段`);
            this.log('INFO', `总时长: ${Math.round(this.durationSecond)} 秒`);
            
            if (hasEncryption) {
                this.log('INFO', '检测到AES加密，准备设置解密...');
            }

            if (this.tsUrlList.length === 0) {
                this.log('ERROR', 'M3U8解析结果为空', 'M3U8内容可能无效或格式不支持');
                throw new Error('M3U8文件中未找到有效的视频片段');
            }

            // 设置下载范围
            this.setupDownloadRange();

            // 检查AES加密
            if (m3u8Str.includes('#EXT-X-KEY')) {
                await this.setupAESDecryption(m3u8Str);
            }

            // 开始下载
            this.downloading = true;
            document.getElementById('download-controls').style.display = 'block';
            document.getElementById('progress-info').classList.add('show');
            
            this.log('INFO', `=== 开始下载 ${this.rangeDownload.targetSegment} 个片段 ===`);
            this.showStatus(`开始下载 ${this.rangeDownload.targetSegment} 个片段...`, 'info');
            this.updateProgress();
            
            await this.downloadSegments();
        }

        // 检查是否为主播放列表（多码率M3U8）
        checkMasterPlaylist(lines) {
            return lines.some(line => {
                const trimmed = line.trim();
                return trimmed.startsWith('#EXT-X-STREAM-INF') || 
                       trimmed.startsWith('#EXT-X-I-FRAME-STREAM-INF') ||
                       trimmed.startsWith('#EXT-X-MEDIA');
            });
        }

        // 处理主播放列表
        async handleMasterPlaylist(lines) {
            const variants = [];
            
            this.log('INFO', `开始解析主播放列表，共 ${lines.length} 行内容`);
            this.log('DEBUG', `主播放列表前10行: ${lines.slice(0, 10).join(' | ')}`);
            
            for (let i = 0; i < lines.length; i++) {
                const line = lines[i].trim();
                
                if (line.startsWith('#EXT-X-STREAM-INF')) {
                    const nextLine = lines[i + 1]?.trim();
                    if (nextLine && !nextLine.startsWith('#')) {
                        const bandwidth = this.extractBandwidth(line);
                        const resolution = this.extractResolution(line);
                        const resolvedUrl = this.resolveUrl(nextLine, this.url);
                        
                        variants.push({
                            url: resolvedUrl,
                            bandwidth,
                            resolution,
                            line: line,
                            originalPath: nextLine
                        });
                        
                        this.log('DEBUG', `发现变体流: 码率=${bandwidth}bps, 分辨率=${resolution}, 原始路径=${nextLine}, 完整URL=${resolvedUrl}`);
                    }
                }
            }

            if (variants.length === 0) {
                this.log('ERROR', '多码率M3U8中未找到有效的变体流');
                this.log('DEBUG', `原始M3U8内容: ${lines.join('\\n')}`);
                throw new Error('多码率M3U8中未找到有效的变体流');
            }

            this.log('INFO', `找到 ${variants.length} 个码率选项`);
            variants.forEach((variant, index) => {
                this.log('INFO', `选项 ${index + 1}: ${variant.bandwidth}bps, ${variant.resolution}`);
            });

            // 选择最高码率
            const selectedVariant = variants.reduce((prev, current) => {
                return (current.bandwidth > prev.bandwidth) ? current : prev;
            });

            this.log('SUCCESS', `自动选择最高码率: ${selectedVariant.bandwidth}bps, 分辨率: ${selectedVariant.resolution}`);
            this.log('INFO', `切换到媒体播放列表: ${selectedVariant.url}`);

            // 递归解析选中的媒体播放列表
            this.url = selectedVariant.url;
            await this.getM3U8();
        }

        // 提取码率信息
        extractBandwidth(line) {
            const match = line.match(/BANDWIDTH=(\d+)/);
            return match ? parseInt(match[1]) : 0;
        }

        // 提取分辨率信息
        extractResolution(line) {
            const match = line.match(/RESOLUTION=(\d+x\d+)/);
            return match ? match[1] : '未知';
        }

        // 设置下载范围
        setupDownloadRange() {
            const startInput = document.getElementById('start-segment');
            const endInput = document.getElementById('end-segment');
            
            const startSegment = Math.max(parseInt(startInput.value) || 1, 1);
            const endSegment = Math.min(parseInt(endInput.value) || this.tsUrlList.length, this.tsUrlList.length);
            
            this.rangeDownload.startSegment = Math.min(startSegment, endSegment);
            this.rangeDownload.endSegment = Math.max(startSegment, endSegment);
            this.rangeDownload.targetSegment = this.rangeDownload.endSegment - this.rangeDownload.startSegment + 1;
            
            this.downloadIndex = this.rangeDownload.startSegment - 1;
            this.finishNum = 0;
            this.errorNum = 0;
            this.mediaFileList = new Array(this.rangeDownload.targetSegment);
        }

        // 设置AES解密
        async setupAESDecryption(m3u8Str) {
            this.log('INFO', '开始设置AES解密...');
            
            const keyMatch = m3u8Str.match(/#EXT-X-KEY:(.+)/);
            if (!keyMatch) {
                this.log('WARN', '未找到EXT-X-KEY标签，跳过AES解密设置');
                return;
            }

            const keyInfo = keyMatch[1];
            this.aesConf.method = (keyInfo.match(/METHOD=([^,\s]+)/) || [])[1] || '';
            this.aesConf.uri = (keyInfo.match(/URI="([^"]+)"/) || [])[1] || '';
            this.aesConf.iv = (keyInfo.match(/IV=([^,\s]+)/) || [])[1] || '';

            this.log('DEBUG', `AES加密方法: ${this.aesConf.method}`);
            this.log('DEBUG', `密钥URI: ${this.aesConf.uri}`);
            this.log('DEBUG', `初始向量IV: ${this.aesConf.iv || '未指定，将使用片段索引'}`);

            if (this.aesConf.uri) {
                this.aesConf.uri = this.resolveUrl(this.aesConf.uri, this.url);
                this.log('DEBUG', `解析后的密钥URL: ${this.aesConf.uri}`);
                
                try {
                    this.log('INFO', '正在获取AES密钥...');
                    const keyStartTime = Date.now();
                    
                    const keyResponse = await this.fetchWithRetry(this.aesConf.uri, {
                        method: 'GET',
                        headers: this.getOptimalHeaders(this.aesConf.uri)
                    });
                    
                    const keyFetchTime = Date.now() - keyStartTime;
                    this.log('DEBUG', `密钥获取耗时: ${keyFetchTime}ms`);
                    
                    if (!keyResponse.ok) {
                        const error = `HTTP ${keyResponse.status}: ${keyResponse.statusText}`;
                        this.log('ERROR', `AES密钥获取失败: ${error}`);
                        throw new Error(`无法获取AES密钥 - ${error}`);
                    }
                    
                    this.aesConf.key = await keyResponse.arrayBuffer();
                    const keySize = this.aesConf.key.byteLength;
                    this.log('SUCCESS', `AES密钥获取成功，大小: ${keySize} 字节`);
                    
                    if (keySize !== 16 && keySize !== 24 && keySize !== 32) {
                        this.log('WARN', `AES密钥大小异常: ${keySize} 字节，标准大小应为 16/24/32 字节`);
                    }
                    
                    this.log('DEBUG', '初始化AES解密器...');
                    this.aesConf.decryptor = new AESDecryptor();
                    this.aesConf.decryptor.constructor();
                    this.aesConf.decryptor.expandKey(this.aesConf.key);
                    
                    if (this.aesConf.iv) {
                        this.aesConf.iv = this.aesConf.stringToBuffer(this.aesConf.iv);
                        this.log('DEBUG', `使用自定义IV，大小: ${this.aesConf.iv.byteLength} 字节`);
                    } else {
                        this.log('DEBUG', '未指定IV，将为每个片段使用基于索引的IV');
                    }
                    
                    this.log('SUCCESS', 'AES解密器初始化完成');
                    this.showStatus('AES解密已准备就绪', 'info');
                    
                } catch (error) {
                    this.log('ERROR', 'AES解密设置失败', error.message);
                    throw new Error('设置AES解密失败: ' + error.message);
                }
            } else {
                this.log('ERROR', 'AES密钥URI为空，无法设置解密');
                throw new Error('AES加密配置无效：缺少密钥URI');
            }
        }

        // 下载所有片段
        async downloadSegments() {
            const downloadPromises = [];
            
            // 创建并发下载任务
            for (let i = 0; i < Math.min(this.maxConcurrentDownloads, this.rangeDownload.targetSegment); i++) {
                downloadPromises.push(this.downloadWorker());
            }
            
            // 等待所有下载完成
            await Promise.all(downloadPromises);
            
            if (this.finishNum === this.rangeDownload.targetSegment) {
                await this.completeDownload();
            }
        }

        // 下载工作器
        async downloadWorker() {
            while (this.downloading && this.downloadIndex < this.rangeDownload.endSegment && !this.isPause) {
                const index = this.downloadIndex;
                this.downloadIndex++;
                
                if (this.finishList[index] && this.finishList[index].status === 'pending') {
                    await this.downloadSegment(index);
                }
                
                // 短暂延迟以避免过于频繁的请求
                await new Promise(resolve => setTimeout(resolve, 10));
            }
        }

        // 下载单个片段
        async downloadSegment(index) {
            if (!this.downloading || this.isPause) return;
            
            this.finishList[index].status = 'downloading';
            this.updateProgress();
            
            const segmentUrl = this.tsUrlList[index];
            const startTime = Date.now();
            
            try {
                // 只对前5个和最后3个片段记录详细日志，避免日志过多
                const shouldLogDetails = index < 5 || index >= this.tsUrlList.length - 3;
                
                if (shouldLogDetails) {
                    this.log('DEBUG', `开始下载片段 ${index + 1}/${this.tsUrlList.length}: ${segmentUrl}`);
                }
                
                const response = await this.fetchWithRetry(segmentUrl, {
                    method: 'GET',
                    headers: this.getOptimalHeaders(segmentUrl)
                }, 2); // 片段下载只重试2次，避免太慢
                
                if (!response.ok) {
                    const error = `HTTP ${response.status}: ${response.statusText}`;
                    this.log('ERROR', `片段 ${index + 1} 下载失败: ${error}`, segmentUrl);
                    throw new Error(error);
                }
                
                let data = await response.arrayBuffer();
                const downloadTime = Date.now() - startTime;
                const sizeMB = (data.byteLength / 1024 / 1024).toFixed(2);
                
                if (shouldLogDetails) {
                    this.log('DEBUG', `片段 ${index + 1} 下载完成: ${sizeMB}MB, 用时 ${downloadTime}ms`);
                }
                
                // AES解密
                if (this.aesConf.decryptor) {
                    const decryptStart = Date.now();
                    const iv = this.aesConf.iv || new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, index]);
                    data = this.aesConf.decryptor.decrypt(data, 0, iv.buffer || iv, true);
                    const decryptTime = Date.now() - decryptStart;
                    
                    if (shouldLogDetails) {
                        this.log('DEBUG', `片段 ${index + 1} AES解密完成，用时 ${decryptTime}ms`);
                    }
                }
                
                // MP4转换
                if (this.isGetMP4 && SimpleMP4Converter.isMP4ConversionSupported()) {
                    try {
                        const convertStart = Date.now();
                        data = await SimpleMP4Converter.convertToMP4(data, this.durationSecond);
                        const convertTime = Date.now() - convertStart;
                        
                        if (shouldLogDetails) {
                            this.log('DEBUG', `片段 ${index + 1} MP4转换完成，用时 ${convertTime}ms`);
                        }
                    } catch (error) {
                        this.log('WARN', `片段 ${index + 1} MP4转换失败，保持原格式`, error.message);
                    }
                }
                
                this.mediaFileList[index - this.rangeDownload.startSegment + 1] = data;
                this.finishList[index].status = 'success';
                this.finishNum++;
                
                // 每完成50个片段记录一次进度
                if (this.finishNum % 50 === 0 || this.finishNum === this.rangeDownload.targetSegment) {
                    const progress = ((this.finishNum / this.rangeDownload.targetSegment) * 100).toFixed(1);
                    this.log('INFO', `下载进度: ${this.finishNum}/${this.rangeDownload.targetSegment} (${progress}%)`);
                }
                
            } catch (error) {
                const totalTime = Date.now() - startTime;
                this.log('ERROR', `片段 ${index + 1} 下载失败 (耗时 ${totalTime}ms)`, `${error.message} - URL: ${segmentUrl}`);
                console.error(`下载片段 ${index + 1} 失败:`, error);
                this.finishList[index].status = 'error';
                this.errorNum++;
            }
            
            this.updateProgress();
        }

        // 完成下载
        async completeDownload() {
            this.downloading = false;
            document.getElementById('download-controls').style.display = 'none';
            
            const fileName = this.title || this.generateFileName();
            const fileExtension = this.isGetMP4 ? 'mp4' : 'ts';
            const totalTime = Date.now() - this.beginTime.getTime();
            const totalSizeMB = this.mediaFileList.filter(Boolean).reduce((sum, data) => sum + data.byteLength, 0) / 1024 / 1024;
            
            this.log('SUCCESS', '=== 下载任务完成 ===');
            this.log('INFO', `文件名: ${fileName}.${fileExtension}`);
            this.log('INFO', `总大小: ${totalSizeMB.toFixed(2)} MB`);
            this.log('INFO', `总耗时: ${Math.round(totalTime / 1000)} 秒`);
            this.log('INFO', `平均速度: ${(totalSizeMB / (totalTime / 1000) * 8).toFixed(2)} Mbps`);
            this.log('INFO', `成功片段: ${this.finishNum}/${this.rangeDownload.targetSegment}`);
            
            if (this.errorNum > 0) {
                this.log('WARN', `失败片段: ${this.errorNum}个，建议查看错误列表并重试`);
            }
            
            this.downloadFile(this.mediaFileList.filter(Boolean), `${fileName}.${fileExtension}`);
            this.showStatus(`下载完成！文件: ${fileName}.${fileExtension}`, 'success');
        }

        // 下载文件
        downloadFile(dataList, fileName) {
            const mimeType = this.isGetMP4 ? 'video/mp4' : 'video/MP2T';
            const blob = new Blob(dataList, { type: mimeType });
            
            const link = document.createElement('a');
            link.href = URL.createObjectURL(blob);
            link.download = fileName;
            link.style.display = 'none';
            
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            
            // 清理对象URL
            setTimeout(() => URL.revokeObjectURL(link.href), 1000);
        }

        // 暂停/恢复下载
        togglePause() {
            this.isPause = !this.isPause;
            const status = this.isPause ? '已暂停' : '已恢复';
            this.showStatus(`下载${status}`, 'info');
            
            if (!this.isPause) {
                this.downloadSegments(); // 恢复下载
            }
        }

        // 停止下载
        stopDownload() {
            this.downloading = false;
            this.isPause = false;
            document.getElementById('download-controls').style.display = 'none';
            this.showStatus('下载已停止', 'info');
        }

        // 强制下载已完成的片段
        forceDownload() {
            const completedSegments = this.mediaFileList.filter(Boolean);
            if (completedSegments.length > 0) {
                const fileName = this.generateFileName();
                const fileExtension = this.isGetMP4 ? 'mp4' : 'ts';
                this.downloadFile(completedSegments, `${fileName}_partial.${fileExtension}`);
                this.showStatus(`强制下载完成！已下载 ${completedSegments.length} 个片段`, 'success');
            } else {
                this.showStatus('没有已完成的片段可以下载', 'error');
            }
        }

        // 重试下载指定片段
        async retry(index) {
            if (this.finishList[index] && this.finishList[index].status === 'error') {
                this.finishList[index].status = 'pending';
                this.errorNum--;
                this.updateProgress();
                await this.downloadSegment(index);
            }
        }

        // 重试所有错误片段
        async retryAllErrors() {
            const errorIndexes = [];
            for (let i = 0; i < this.finishList.length; i++) {
                if (this.finishList[i] && this.finishList[i].status === 'error') {
                    errorIndexes.push(i);
                }
            }

            if (errorIndexes.length === 0) {
                this.showStatus('没有失败的片段需要重试', 'info');
                return;
            }

            this.showStatus(`开始重试 ${errorIndexes.length} 个失败片段...`, 'info');

            // 重置错误片段状态
            errorIndexes.forEach(index => {
                this.finishList[index].status = 'pending';
            });
            this.errorNum = 0;
            this.updateProgress();

            // 并发重试
            const retryPromises = errorIndexes.map(index => this.downloadSegment(index));
            await Promise.all(retryPromises);

            if (this.errorNum === 0) {
                this.showStatus('所有失败片段重试成功！', 'success');
            } else {
                this.showStatus(`重试完成，仍有 ${this.errorNum} 个片段失败`, 'error');
            }
        }

        // 生成文件名
        generateFileName() {
            if (this.title) return this.title;
            
            const now = new Date();
            return `m3u8_${now.getFullYear()}_${(now.getMonth() + 1).toString().padStart(2, '0')}_${now.getDate().toString().padStart(2, '0')}_${now.getHours().toString().padStart(2, '0')}_${now.getMinutes().toString().padStart(2, '0')}_${now.getSeconds().toString().padStart(2, '0')}`;
        }

        // 解析相对URL为绝对URL
        resolveUrl(url, baseUrl) {
            if (url.startsWith('http://') || url.startsWith('https://')) {
                return url;
            }
            
            const base = new URL(baseUrl);
            
            if (url.startsWith('/')) {
                return `${base.protocol}//${base.host}${url}`;
            } else {
                const pathParts = base.pathname.split('/');
                pathParts.pop(); // 移除文件名
                return `${base.protocol}//${base.host}${pathParts.join('/')}/${url}`;
            }
        }
    }

    // 初始化下载器
    function init() {
        // 等待页面完全加载
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', () => {
                setTimeout(() => new M3U8Downloader(), 1000);
            });
        } else {
            setTimeout(() => new M3U8Downloader(), 1000);
        }
    }

    // 启动
    init();

})();

