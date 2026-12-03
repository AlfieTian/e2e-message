# E2E Message

一个基于命令行的端到端加密通信工具。双方通过交换公钥建立安全通道，使用后量子混合密钥交换（P-256 ECDH + ML-KEM-1024）和 AES-256-GCM 加密算法，支持前向保密。

[English](README.md)

## 安装

### 从 Release 下载

前往 [GitHub Releases](https://github.com/AlfieTian/e2e-message/releases) 下载对应平台的预编译二进制文件。支持 Linux、macOS、Windows 的多种架构。

### 从源码构建

需要 Go 1.25 或更高版本。

```bash
git clone git@github.com:AlfieTian/e2e-message.git
cd e2e-message
go build -o e2e-message
```

## 快速开始

### 1. 启动程序

双方各自启动程序：

```
./e2e-message
```

启动后会显示你的公钥：

```
=== E2E Message - End-to-End Encryption Tool ===

Your public key (share this with your peer):
BPx7kG...（Base64 编码的公钥）
```

### 2. 交换公钥

将你的公钥通过任意渠道（聊天、邮件等）发送给对方。

### 3. 导入对方公钥

使用 `key` 命令导入对方的公钥。程序会输出一段**握手数据**（后量子 ML-KEM 密文），需要发回给对方：

```
> key BQx8mH...（对方的公钥）
Peer public key imported successfully!

Send this handshake to your peer (post-quantum ML-KEM ciphertext):
EnF3a9...（Base64 编码的握手数据）

Then import the peer's handshake with: key <their-handshake>
```

### 4. 导入对方握手数据

同样使用 `key` 命令导入对方发来的握手数据：

```
> key EmQ1c2...（对方的握手数据）
Peer handshake imported successfully!
Secure channel established (hybrid P-256 + ML-KEM-1024). You can now encrypt and decrypt messages.

=== Security Verification ===
Verify these words match on both sides to ensure no MITM attack:
  apple - dragon - forest - mirror - ocean
```

双方需要确认显示的验证词完全一致，以排除中间人攻击。

### 5. 发送加密消息

使用 `e` 命令加密消息：

```
> e 你好，这是一条加密消息
0 SGVsbG8gV29ybGQ...（加密后的密文）
```

将输出的整行内容（数字和密文）发送给对方。

### 6. 接收并解密消息

收到对方发来的密文后，直接粘贴即可自动解密：

```
> 0 SGVsbG8gV29ybGQ...
你好，这是一条加密消息
```

也可以使用 `d` 命令显式解密：

```
> d 0 SGVsbG8gV29ybGQ...
```

## 命令参考

| 命令 | 说明 |
|------|------|
| `key <公钥>` / `key <握手数据>` | 先导入对方公钥（输出己方握手数据），再导入对方握手数据以建立安全通道 |
| `e <明文>` | 加密消息 |
| `d <序号> <密文>` | 解密消息 |
| `<序号> <密文>` | 自动解密（输入以数字开头时触发） |
| `status` | 查看当前会话状态、消息计数和验证词 |
| `help` | 显示帮助信息 |
| `quit` / `exit` / `q` | 退出程序 |

## 使用说明

### 提示符

提示符会显示最近收到的消息序号：

```
[#3] >
```

这表示最近解密的消息序号为 3。

### 消息格式

加密后的输出格式为 `序号 上一链长度 棘轮公钥 密文`，例如：

```
0 0 BH3k... base64ciphertext...
1 0 BH3k... base64ciphertext...
0 2 BKq9... base64ciphertext...
```

序号在每条发送链内从 0 开始递增，棘轮公钥更换时归零；第二个字段是上一条发送链的长度，接收方据此保留仍在路上的消息的密钥。请始终复制整行。

### 前向保密

每条消息使用独立的密钥加密。即使某条消息的密钥泄露，也不会影响其他消息的安全性。工具支持乱序和延迟到达的消息（包括来自上一棘轮轮次的消息，以及双方同时发送的消息），每条链最多容忍 100 条跳跃消息（总缓存上限 1000 条）。

### 验证词

建立安全通道后，双方会看到 5 个验证词。请通过电话或其他可信渠道确认双方的验证词完全一致。如果不一致，说明通信可能遭受了中间人攻击，应立即终止会话。

### 快捷操作

- 支持上下方向键浏览命令历史
- 按两次 Ctrl+C 强制退出

## 典型使用流程

```
Alice                                    Bob
─────                                    ───
启动程序，得到公钥 A                       启动程序，得到公钥 B
        ──── 公钥 A ────>
        <──── 公钥 B ────
key <公钥B> → 输出握手 HA                 key <公钥A> → 输出握手 HB
        ──── 握手 HA ────>
        <──── 握手 HB ────
key <HB>                                  key <HA>
确认验证词一致                             确认验证词一致
e 你好
        ──── 0 密文 ────>
                                          粘贴 "0 密文" 解密
                                          e 收到了
        <──── 0 密文 ────
粘贴 "0 密文" 解密
```

## 技术细节

- 密钥交换：P-256 ECDH + ML-KEM-1024（NIST FIPS 203）混合
- 对称加密：AES-256-GCM
- 密钥派生：HKDF-SHA256
- 前向保密：Double Ratchet（HKDF 对称链 + P-256 DH 棘轮）
- 验证词：从混合主密钥派生

### 后量子混合握手

每个公钥包含 P-256 ECDH 公钥、P-256 棘轮公钥和 ML-KEM-1024 封装公钥（约 2268 个 Base64 字符）。导入对方公钥后，双方各自向对方封装一个新的 ML-KEM 共享密钥，并把密文作为握手数据发给对方（约 2092 个字符）。会话主密钥为：

```
HKDF-SHA256(ECDH || ML-KEM_发起方 || ML-KEM_响应方, info = 所有公钥与密文的转录哈希)
```

只要 P-256 ECDH 与 ML-KEM-1024 **任意一个**未被攻破，主密钥就是安全的：即使未来量子计算机攻破椭圆曲线，也无法解密今天被截获的流量（"先存储、后解密"攻击）；而如果较新的 ML-KEM 被发现缺陷，安全性也不会低于现有的经典水平。所有棘轮密钥都由该主密钥派生，因此每条消息都具备后量子机密性。

限制：每次回复时的 DH 棘轮步骤仍为经典 P-256，因此"被攻破后自愈"（会话状态泄露后的恢复）只对经典攻击者成立。

v0.3 的密钥与 v0.2.x 不兼容，双方都需要升级。

## 运行测试

```bash
go test -v
```

## 许可证

GNU General Public License v3.0
