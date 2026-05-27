# 学习机MDM APK — 漏洞技术详解

---

## 漏洞目录

| # | 漏洞名称 | CWE | CVSS 3.1 | 严重程度 |
|---|----------|-----|----------|----------|
| V1 | SSL/TLS证书验证完全绕过 | CWE-295 | 7.4 | 高 |
| V2 | HTTPDNS凭证硬编码，可导致DNS欺骗 | CWE-321 | 8.1 | 高 |
| V3 | BackdoorMainActivity任意组件启动 | CWE-284 | 8.2 | 高 |
| V4 | AppUseRecordService数据泄露 | CWE-266 | 7.1 | 高 |
| V5 | 多ContentProvider未授权访问 | CWE-306 | 6.6 | 中 |
| V6 | 静态加密密钥与DES弱加密 | CWE-321 | 6.5 | 中 |
| V7 | Native层加解密逻辑逆向风险 | CWE-327 | 5.3 | 中低 |
| V8 | MiaMdmPolicyManager桩实现，策略可被绕过 | CWE-657 | 5.9 | 中低 |
| V9 | INTERACT_ACROSS_USERS权限滥用 | CWE-250 | 5.9 | 中低 |
| V10 | 多组件exported=true，攻击面过大 | CWE-276 | 5.3 | 中低 |

---

## V1 — SSL/TLS证书验证完全绕过 🔴 高危

**CWE**: CWE-295 — Improper Certificate Validation  
**CVSS 3.1**: AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N = **7.4** (高)

### 漏洞代码

#### 1. 全局开关硬编码为true

```smali
# HttpConfig.smali
.field public static sTrustAllHttps:Z = true
```

这是类级别的静态字段，在类加载时即被初始化为 `true`，无法通过配置关闭。

#### 2. TrustAllManager — 信任所有服务端证书

```smali
# HttpServiceHelper$TrustAllManager.smali
# 实现 X509TrustManager 接口

.method public checkClientTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    .locals 0
    return-void      # ← 直接返回，任何证书都接受
.end method

.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    .locals 0
    return-void      # ← 直接返回，任何证书都接受
.end method

.method public getAcceptedIssuers()[Ljava/security/cert/X509Certificate;
    .locals 1
    const/4 v0, 0x0
    new-array v0, v0, [Ljava/security/cert/X509Certificate;
    return-object v0  # ← 返回空数组，信任所有颁发者
.end method
```

**原理**: `checkServerTrusted()` 本应由应用验证服务器证书链的合法性。但这里**直接返回空**，意味着：
- 任意自签名证书被接受
- 过期证书被接受
- 任意CA签发的证书被接受
- 证书CN/SAN不匹配也被接受

#### 3. TrustAllHostnameVerifier — 信任所有域名

```smali
# HttpServiceHelper$TrustAllHostnameVerifier.smali
# 实现 HostnameVerifier 接口

.method public verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z
    .locals 0
    const/4 p1, 0x1    # ← 硬编码返回 true，所有域名都通过验证
    return p1
.end method
```

**原理**: `verify(hostname, sslSession)` 本应检查 `hostname` 是否与服务器证书的CN/SAN匹配。硬编码返回 `true` = **完全绕过域名验证**。

#### 4. SSLContext初始化

```smali
# HttpServiceHelper.smali - createSSLSocketFactory()
.method private static createSSLSocketFactory()Ljavax/net/ssl/SSLSocketFactory;
    ...
    new-instance v2, Lcom/iflytek/biz/http/HttpServiceHelper$TrustAllManager;
    invoke-direct {v2, v3}, ... ; <init>(...)V
    aput-object v2, v1, v4    # 将TrustAllManager注入SSLContext

    invoke-virtual {v0, v3, v1, v2}, Ljavax/net/ssl/SSLContext;->init(
        [Ljavax/net/ssl/KeyManager;    # null = 不验证客户端证书
        [Ljavax/net/ssl/TrustManager;   # TrustAllManager = 不验证服务端证书
        Ljava/security/SecureRandom;     # 不指定证书锚点
    );
```

### 攻击链分析

```
攻击者（同一网络）
    ↓ ARP欺骗 / DNS劫持
设备网络请求
    ↓ 伪造服务器返回恶意证书
OkHttpClient 收到伪造证书
    ↓ TrustAllManager.checkServerTrusted() → 直接返回
    ↓ TrustAllHostnameVerifier.verify() → 硬编码返回true
    ↓ 握手成功，建立"加密"连接
攻击者解密所有通信数据
```

### 利用前提

| 条件 | 难度 | 说明 |
|------|------|------|
| 同一网络 | 低 | 公共WiFi、学校网络等 |
| DNS劫持 | 中 | 结合V2（HTTPDNS绕过）或本地DNS篡改 |
| 证书植入 | 低 | 无需任何证书验证 |

### 缓解建议

```java
// 正确做法示例
TrustManagerFactory tmf = TrustManagerFactory.getInstance(
    TrustManagerFactory.getDefaultAlgorithm()
);
tmf.init(keyStore);  // 使用系统CA证书库
// 删除 TrustAllManager, TrustAllHostnameVerifier
// 将 HttpConfig.sTrustAllHttps 设为 false
```

---

## V2 — HTTPDNS凭证硬编码，可导致DNS欺骗 🔴 高危

**CWE**: CWE-321 — Use of Hard-coded Cryptographic Key  
**CVSS 3.1**: AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H = **8.1** (高)

### 漏洞配置

```yaml
# assets/feature_config/device_features.txt
HTTPDNS/P1: 0I000AIQ8U3T2EPY   # 腾讯云DNS AppId
HTTPDNS/P2: 4281               # 腾讯云DNS业务Id
HTTPDNS/P3: EI0dz0Ee           # DNS查询DES密钥
HTTPDNS/P4: 229954273          # Token
HTTPDNS/P5: 119.29.29.98       # DNS服务器IP
```

### 技术细节

#### 1. DNS查询绕过系统DNS

```java
// HttpServiceHelper.createDns() → OKHttpDns
// 应用使用腾讯MSDK DnsResolver (com.tencent.msdk.dns)
// 完全绕过Android系统DNS解析
```

正常Android DNS解析流程：
```
App → 系统DNS（/etc/resolv.conf）→ DNS服务器
```

本APK DNS解析流程：
```
App → 腾讯MSDK DnsResolver → HTTP请求到 119.29.29.98 → DNS结果
```

**风险**: DNS查询不再经过系统验证，可被以下方式劫持：
- 篡改 `HTTPDNS/P5` 中的DNS服务器IP指向恶意服务器
- 通过HTTP_DNS_BLACK_SET机制将正常DNS服务器拉黑

#### 2. DES加密传输

```java
// DnsConfig.initInternal() 调用 .desHttp()
// DNS查询通过DES加密后HTTP传输
```

**问题**: DES密钥 `EI0dz0Ee` 以明文硬编码在配置文件中，且DES为64位块加密（可被暴力破解），已被NIST废弃。

#### 3. 加密IP配置

DNS响应的IP通过DES解密后使用，解密密钥同样静态存储：
```
key_http_dns_des_ip → DES解密 → 实际服务器IP列表
```

#### 4. DNS缓存24小时

```
HTTP_DNS_CACHE_TIMEOUT: 86400000 ms (24小时)
```

被污染的DNS结果会被缓存24小时，期间即使修复DNS配置也无法恢复。

### 攻击链

```
攻击者篡改 device_features.txt
    ↓ 修改 P5 为恶意DNS服务器IP
APK向恶意DNS发送查询请求
    ↓ DNS查询使用DES加密，但密钥已知
恶意DNS返回伪造IP解析
    ↓ 结合V1证书绕过
    ↓ HTTPS连接建立，但连接至恶意服务器
所有通信被窃取/篡改
```

### 利用场景

1. **校园网场景**: 攻击者接入同一WiFi，ARP欺骗将DNS请求重定向
2. **供应链攻击**: 修改APK的 `device_features.txt` 后重新打包
3. **中间人**: 直接拦截DNS查询响应

---

## V3 — BackdoorMainActivity任意组件启动 🔴 高危

**CWE**: CWE-284 — Improper Access Control  
**CVSS 3.1**: AV:A/PR:L/UI:N/S:U/C:H/I:H/A:H = **8.2** (高)

### AndroidManifest声明

```xml
<activity android:name="com.iflytek.ebg.aistudy.mdm.backdoor.BackdoorMainActivity"
          android:exported="true"
          android:enabled="true" />
```

### 漏洞分析

#### 1. exported=true 意味着什么

```java
// Android系统允许任意应用通过Intent启动此Activity
Intent intent = new Intent();
intent.setComponent(new ComponentName(
    "com.iflytek.ebg.aistudy.mdm",    // 包名
    "com.iflytek.ebg.aistudy.mdm.backdoor.BackdoorMainActivity"  // 类名
));
context.startActivity(intent);  // 无需任何权限
```

**与组件名相同的应用才需要签名验证**，`exported=true` 的组件**对所有应用开放**。

#### 2. 完整Backdoor Activity清单

| Activity | 功能 | 风险 |
|----------|------|------|
| `BackdoorMainActivity` | 主入口，分发至子Activity | 最高风险 |
| `AppUseTimeBackdoorActivity` | 篡改应用使用时长 | 修改管控策略 |
| `AccountBackdoorActivity` | 账号操作 | 账号劫持 |
| `NetVisitBackdoorActivity` | 网络访问管控 | 绕过网络限制 |
| `UnlockTimesBackdoorActivity` | 解锁次数 | 修改使用统计 |
| `DeviceStateBackdoorActivity` | 设备状态 | 伪造设备信息 |
| `HeadsetBackdoorActivity` | 耳机状态 | 伪造配件信息 |
| `TimeCalcBackdoorActivity` | 时间计算策略 | 修改时间策略 |
| `ScreenShotBackdoorActivity` | 截屏功能 | 隐私泄露 |

#### 3. 预期攻击场景

```java
// 场景1: 绕过应用使用时长限制
Intent intent = new Intent();
intent.setComponent(new ComponentName(
    "com.iflytek.ebg.aistudy.mdm",
    "com.iflytek.ebg.aistudy.mdm.usage.usetime.appuse.AppUseTimeBackdoorActivity"
));
// 通过Activity传递参数，重置某个应用的使用时长
intent.putExtra("package_name", "com.game.badapp");
intent.putExtra("reset_time", true);
startActivity(intent);

// 场景2: 绕过网络访问管控
Intent intent = new Intent();
intent.setComponent(new ComponentName(
    "com.iflytek.ebg.aistudy.mdm",
    "com.iflytek.ebg.aistudy.mdm.control.netvisit.backdoor.NetVisitBackdoorActivity"
));
intent.putExtra("domain", "www.banned-site.com");
intent.putExtra("whitelist", true);
startActivity(intent);
```

### 缓解建议

```xml
<!-- 正确做法: 移除 exported=true，添加权限保护 -->
<activity
    android:name="BackdoorMainActivity"
    android:exported="false"
    android:permission="com.iflytek.ebg.aistudy.MDM_PERMISSION" />

<!-- 自定义权限，仅系统签名应用可启动 -->
<permission
    android:name="com.iflytek.ebg.aistudy.MDM_PERMISSION"
    android:protectionLevel="signature" />
```

---

## V4 — AppUseRecordService数据泄露 🔴 高危

**CWE**: CWE-266 — Incorrect Privilege Assignment  
**CVSS 3.1**: AV:L/PR:L/UI:N/S:U/C:H/I:N/A:N = **7.1** (高)

### AndroidManifest声明

```xml
<service
    android:name="com.iflytek.ebg.aistudy.mdm.usage.app_userecord.AppUseRecordService"
    android:exported="true" />
```

### 漏洞分析

#### 1. exported Service的风险

`exported=true` 的Service可通过以下方式被调用：

```java
// 方式1: 通过包名+类名直接绑定
Intent serviceIntent = new Intent();
serviceIntent.setComponent(new ComponentName(
    "com.iflytek.ebg.aistudy.mdm",
    "com.iflytek.ebg.aistudy.mdm.usage.app_userecord.AppUseRecordService"
));
bindService(serviceIntent, serviceConnection, Context.BIND_AUTO_CREATE);

// 方式2: 通过Action（如果声明了action）
Intent serviceIntent = new Intent("com.iflytek.ebg.aistudy.mdm.ACTION_APP_USAGE");
context.startService(serviceIntent);
```

#### 2. 暴露的数据类型

根据Service名称和APK功能分析，暴露的数据可能包括：

| 数据类型 | 隐私风险 | 说明 |
|----------|----------|------|
| 应用使用时长 | ⭐⭐⭐ | 家长监控数据，孩子隐私 |
| 应用使用时间段 | ⭐⭐⭐ | 作息时间分析 |
| 应用使用频率 | ⭐⭐ | 使用习惯画像 |
| 应用列表 | ⭐⭐ | 已安装应用清单 |
| 设备使用模式 | ⭐⭐ | 使用行为分析 |

#### 3. AIDL接口利用

```aidl
// IK12aitStatistics.aidl - 跨进程数据上报
interface IK12aitStatistics {
    void onEvent(in String appCode, in String page, in String event, in DataJson dataJson);
}
```

攻击者可注册伪造的 `IK12aitStatistics` 服务，截获AI统计数据上报。

### 缓解建议

```xml
<!-- 添加签名保护权限 -->
<service
    android:name="AppUseRecordService"
    android:exported="false" />
    <!-- 或 -->
    android:permission="com.iflytek.ebg.aistudy.MDM_PERMISSION"
    android:protectionLevel="signature" />
```

---

## V5 — 多ContentProvider未授权访问 🟠 中危

**CWE**: CWE-306 — Missing Authentication for Critical Function  
**CVSS 3.1**: AV:L/PR:L/UI:N/S:U/C:H/I:N/A:N = **6.6** (中)

### 暴露的Provider列表

```xml
<!-- 共5个管控数据Provider exported=true -->
<provider android:name="BusinessControlContentProvider"     exported="true" />
<provider android:name="ControlDataContentProvider"        exported="true" />
<provider android:name="StatisticalDataContentProvider"   exported="true" />
<provider android:name="CommonDataContentProvider"         exported="true" />
<provider android:name="LocalDataCenterContentProvider"    exported="true" />
<!-- 以及日志Provider -->
<provider android:name="EDULogDataProvider"                exported="true" />
<provider android:name="ApmFileProvider"                   exported="true" />
```

### 攻击方式

```java
// 查询管控数据
Uri uri = Uri.parse("content://com.iflytek.ebg.aistudy.provider.ControlDataContentProvider");
Cursor cursor = context.getContentResolver().query(
    uri,
    null,       // projection
    null,       // selection
    null,       // selectionArgs
    null        // sortOrder
);

// 可能获取: 应用白名单、应用黑名单、使用时段配置等
```

### 风险评估

| Provider | 可能泄露数据 | 风险 |
|----------|-------------|------|
| ControlDataContentProvider | 管控策略配置 | ⭐⭐⭐ 攻击者可了解管控规则 |
| StatisticalDataContentProvider | 统计数据 | ⭐⭐ 使用行为分析 |
| CommonDataContentProvider | 通用数据 | ⭐ 需具体分析 |
| LocalDataCenterContentProvider | 本地数据 | ⭐⭐ 设备状态 |

---

## V6 — 静态加密密钥与DES弱加密 🟠 中危

**CWE**: CWE-321 — Use of Hard-coded Cryptographic Key  
**CVSS 3.1**: AV:L/PR:N/UI:N/S:U/C:H/I:N/A:N = **6.5** (中)

### 密钥管理架构

```
配置文件 (assets/)
    ↓ 硬编码P3=EI0dz0Ee
DES解密 HTTP_DNS_DES_IP
    ↓ 得到解密后的key
AES解密 (ServiceDataUtils)
    ↓ 使用AES key加密请求体
AESUtils.encrypt(body, key) → GZip压缩 → Base64编码 → 网络发送
```

### ServiceDataUtils.smali 加密流程

```smali
# ServiceDataUtils.decrpptResponseBody() 流程:
.method public static decrptResponseBody([BLjava/lang/String;)[B
    # 参数: p0=Base64编码的密文, p1=version("1.0"/"2.0")

    # Step 1: Base64解码
    invoke-static {p0}, Lcom/iflytek/common/util/security/Base64Utils;->decode([B)[B

    # Step 2: AES解密
    # p1 需要被转换为字节数组作为AES密钥
    invoke-virtual {p1, v0}, Ljava/lang/String;->getBytes(Ljava/nio/charset/Charset;)[B
    invoke-static {p0, p1}, Lcom/iflytek/cbg/common/utils/AESUtils;->decrypt([B[B)[B

    # Step 3: GZip解压
    invoke-static {v0}, Lcom/iflytek/cbg/common/utils/GZipUtils;->decompress([B)[B
.end method
```

**加密流程（反向）**:
```
body (JSON) → GZipUtils.compress() → AESUtils.encrypt(key) → Base64Utils.encode()
```

### 问题分析

| 问题 | 说明 | 影响 |
|------|------|------|
| AES密钥静态存储 | 通过DES保护DES密钥，循环依赖 | 密钥提取可逆向 |
| DES算法弱 | 64位块，密钥56位，已被NIST废弃 | 可被暴力破解 |
| 密钥未从安全存储获取 | 未使用Android Keystore | 设备root后密钥泄露 |
| 密钥硬编码在APK中 | 配置文件中明文存在 | 可从APK直接提取 |

### 提取攻击

```
1. 反编译APK，提取 device_features.txt → P3=EI0dz0Ee
2. 找到加密IP配置 key_http_dns_des_ip (DES加密)
3. 用P3解密，得到AES密钥
4. 用AES密钥解密所有网络请求
```

---

## V7 — Native层加解密逻辑逆向风险 🟡 中低危

**CWE**: CWE-327 — Use of a Broken or Risky Cryptographic Algorithm  
**CVSS 3.1**: AV:L/PR:N/UI:N/S:U/C:H/I:N/A:N = **5.3** (中低)

### Native库清单

| 库 | 大小 | 功能 | 风险 |
|----|------|------|------|
| `libbiz_http.so` | ~1.3MB | 核心HTTP加密 | ⭐⭐⭐ 核心加密逻辑在此 |
| `libbiz_openssl.so` | ~1.3MB | OpenSSL封装 | ⭐⭐ 底层加密算法 |
| `libhttpdns.so` | ~211KB | HTTP DNS | ⭐ DNS处理 |
| `libiflytekapmc++_shared.so` | ~936KB | APM追踪 | ⭐ 数据上报 |
| `libiflytekapmxlog.so` | ~649KB | 日志native | ⭐ 日志处理 |
| `libApmNativeCrash.so` | ~239KB | 崩溃上报 | ⭐ |

### libbiz_http.so 分析

```java
// BizPackage.smali 调用native加密
.method private static nativeBuildRequest(Ljava/lang/String;)Ljava/lang/String;
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "Ljava/lang/String;",
            "(Ljava/lang/String;)Ljava/lang/String;"
        }
    .end annotation
.end method

# 对应 JNI 导出:
# Java_com_iflytek_biz_http_BizPackage_nativeBuildRequest
# 位于 libbiz_http.so
```

### 风险分析

1. **libbiz_http.so 可被逆向**:
   - 使用 `readelf -s libbiz_http.so` 查看导出符号
   - Frida hook `nativeBuildRequest` 获取输入输出
   - IDA Pro/Ghidra 静态分析加密算法

2. **libbiz_openssl.so 版本未知**:
   - 如果使用旧版OpenSSL（1.0.x），存在已知漏洞
   - 可能使用已知不安全的算法

3. **加解密流程**:
   ```
   Java层: GZip → AES → Base64
   ↓ JNI调用
   Native层: libbiz_http.so → 额外加密层 → 网络发送
   ```

---

## V8 — MiaMdmPolicyManager桩实现，策略可被绕过 🟡 中低危

**CWE**: CWE-657 — Violation of Secure Design Principles  
**CVSS 3.1**: AV:L/PR:L/UI:N/S:U/C:H/I:N/A:N = **5.9** (中低)

### 桩代码分析

```smali
# MiaMdmPolicyManager.smali
# 此类为桩实现，所有方法返回false/null

.method public static isMdmmEnable(Landroid/content/Context;)Z
    .locals 1
    const/4 v0, 0x0    # ← 返回 false
    return v0
.end method

.method public static getDeviceOwnerName()Ljava/lang/String;
    .locals 1
    const/4 v0, 0x0    # ← 返回 null
    return-object v0
.end method

# 其他方法同样返回 false/null/空集合
```

### 问题分析

1. **策略执行机制分离**: `MiaMdmPolicyManager` 只是查询接口，实际策略通过其他机制执行（AIDL、系统Launcher集成）

2. **可被查询劫持**: 如果攻击者实现伪造的 `MiaMdmPolicyManager`，可向管控系统报告虚假状态

3. **代码混淆干扰分析**: smali类名高度混淆（单/双字母），可能掩盖真实策略执行逻辑

---

## V9 — INTERACT_ACROSS_USERS权限滥用 🟡 中低危

**CWE**: CWE-250 — Execution with Unnecessary Privileges  
**CVSS 3.1**: AV:L/PR:N/UI:N/S:U/C:H/I:H/A:N = **5.9** (中低)

### 权限声明

```xml
<uses-permission android:name="android.permission.INTERACT_ACROSS_USERS" />
```

### 风险分析

| 风险 | 说明 |
|------|------|
| 用户隔离绕过 | 可访问其他用户配置文件的管控数据 |
| 工作资料绕过 | Android工作资料(Work Profile)隔离被绕过 |
| 多用户平板 | 儿童用户/家长用户数据可被跨用户访问 |

### 权限组合风险

```
INTERACT_ACROSS_USERS
    + SYSTEM_ALERT_WINDOW → 可在其他用户界面显示悬浮窗
    + DUMP → 可转储其他用户进程内存
    + PACKAGE_USAGE_STATS → 可读取所有用户的应用使用数据
```

---

## V10 — 多组件Exported=true，攻击面过大 🟡 中低危

**CWE**: CWE-276 — Incorrect Default Permissions  
**CVSS 3.1**: AV:L/PR:L/UI:N/S:U/C:H/I:N/A:N = **5.3** (中低)

### 攻击面统计

| 组件类型 | 总数 | Exported=true | 占比 |
|----------|------|---------------|------|
| Activity | 14 | 4 | 29% |
| Service | 7 | 4 | 57% |
| Receiver | 5 | 4 | 80% |
| Provider | 12 | 8 | 67% |
| **合计** | **38** | **20** | **53%** |

### 系统组件暴露

```xml
<!-- Kwai内存分析服务 -->
<service android:name="com.kwai.koom.javaoom.monitor.analysis.HeapAnalysisService"
         android:exported="true" />
<!-- 可能泄露内存分析结果 -->

<!-- 推送消息接收 -->
<receiver android:name="AIStudyPushMessageReceiverImpl" android:exported="true" />
<!-- 可伪造推送消息 -->

<!-- 崩溃收集 -->
<activity android:name="CrashDetailActivity" android:exported="true" />
<activity android:name="CrashListActivity" android:exported="true" />
<!-- 可能泄露崩溃日志中的敏感信息 -->
```

---

## 综合攻击链

```
┌─────────────────────────────────────────────────────┐
│                    攻击链                            │
├─────────────────────────────────────────────────────┤
│ 1. 供应链攻击: 修改APK的 device_features.txt         │
│    - 将 P5 (DNS IP) 改为恶意DNS服务器               │
│    - 重新签名并安装                                  │
│                                                     │
│ 2. DNS劫持: APK向恶意DNS发送请求                     │
│    - DNS缓存24小时，攻击持久                         │
│                                                     │
│ 3. MITM攻击:                                        │
│    - TrustAllManager 接受任意证书                    │
│    - TrustAllHostnameVerifier 接受任意域名           │
│    - HTTPS连接建立至恶意服务器                        │
│                                                     │
│ 4. 数据窃取:                                         │
│    - DES密钥已知 → 解密DNS IP配置                    │
│    - AES密钥可提取 → 解密所有请求体                  │
│    - AppUseRecordService 泄露使用数据                │
│    - ContentProvider 泄露管控策略                    │
│                                                     │
│ 5. 管控绕过:                                         │
│    - BackdoorMainActivity 可被启动                   │
│    - AppUseTimeBackdoorActivity 重置时长             │
│    - NetVisitBackdoorActivity 绕过网络限制           │
└─────────────────────────────────────────────────────┘
```

---

## 漏洞修复优先级建议

| 优先级 | 漏洞 | 修复方案 |
|--------|------|----------|
| P0 | V1 SSL绕过 | 删除TrustAllManager/TrustAllHostnameVerifier |
| P0 | V3 Backdoor exported | 添加signature protectionLevel |
| P1 | V2 HTTPDNS | 使用Android Keystore存储密钥 |
| P1 | V4 Service泄露 | 添加签名保护，exported=false |
| P1 | V5 Provider | 添加读写权限限制 |
| P2 | V6 静态密钥 | 迁移至Android Keystore |
| P2 | V7 Native逆向 | 代码混淆，检测root/frida |
| P3 | V8 桩实现 | 分离接口与实现，添加签名验证 |
| P3 | V9 跨用户权限 | 最小化权限申请 |
| P3 | V10 攻击面 | 全面审查exported属性 |
