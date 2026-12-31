# lanx

> **面向局域网多机与 AI Agent 的加密远程执行 CLI：命令执行、后台任务托管、交互终端、文件传输、回环端口转发，一应俱全。**
>
> 配对一次，终身按设备名直连；哪怕路由器 DHCP 换了 IP、或是沙盒虚拟机隔着 NAT，也能自动加密找回。

[English](README.md) · [架构说明](docs/architecture.md) · [协议规范](docs/protocol.md) · [安全模型](docs/security.md)

---

```sh
lanx run workstation uname -a
lanx run -d --request-id train-1 workstation ./train.sh
lanx jobs logs workstation train-1
lanx shell workstation
lanx cp ./model.gguf workstation:~/models/model.gguf
lanx forward add workstation 8000:8000
```

## 为什么做 `lanx`？

如果你家里或办公室有几台局域网机器（比如 MacBook + Linux/WSL 4090 算力机 + 跑 AI Agent 的沙盒虚拟机），传统方案各有痛点：

- **对比原生 SSH**：不用折腾 `sshd`、公钥配置、WSL 端口映射和容易失灵的 `.local` 域名；断连自动清理远端进程组，长任务直接交给目标机 daemon 托管，自带 `--request-id` 幂等防重复执行与统一 `--json` 输出。
- **对比 Tailscale 等虚拟组网**：纯局域网点对点直连，不要外部账号、不走控制服务器、不装会和 Clash / Mihomo / Surge 打架的 TUN 虚拟网卡。
- **为 AI Agent 与人类共同设计**：支持结构化 `--json` 信封、明确的 `execution_state` 失败语义，并内置 Agent 使用技能（`lanx skills get`）。

## 安装

### 预编译单二进制（macOS / Linux）

```sh
curl -fsSL https://raw.githubusercontent.com/shan-mx/lanx/main/scripts/install.sh | sh
```

安装指定版本：

```sh
curl -fsSL https://raw.githubusercontent.com/shan-mx/lanx/main/scripts/install.sh | sh -s -- v0.1.0
```

脚本自动校验 `SHA256SUMS` 并安装到 `~/.local/bin/lanx`（可通过 `LANX_INSTALL_DIR` 指定目录）。

### 通过 Go 安装（需 Go 1.24+）

```sh
go install github.com/shan-mx/lanx/cmd/lanx@latest
```

## 快速上手

### 1. 在目标机器启动 daemon

前台运行：

```sh
lanx daemon --name workstation
```

或注册系统自启（macOS `launchd` / Linux `systemd --user`）：

```sh
lanx service install
lanx service status
```

默认固定监听 TCP `:54117`；如需自定义端口传 `--listen :54118`，纯控制端托管端口转发可传 `--listen none` 不开局域网入站端口。卸载服务（`lanx service uninstall`）仅移除自启配置，不会删除 `lanx` 可执行文件。

### 2. 完成首次配对

在目标机器上打开单次配对窗口：

```sh
lanx pair invite
# 或以「临时访问模式」配对（默认锁定，需每次显式限时放行）：
lanx pair invite --temporary
```

在控制端粘贴邀请码（推荐 `--stdin` 避免令牌留在 shell 历史中）：

```sh
printf '%s\n' '<invite-token>' | lanx pair join --stdin --slug workstation
```

核对两端屏幕显示的 8 位 SAS 校验码（`XXXX-XXXX`）一致后，在目标机器上输入 `y` 确认即可完成配对。

### 临时访问授权（按设备可选）

对于个人电脑、沙盒宿主机等不宜常驻放开操控的设备，可将特定控制端设为 `temporary` 模式（默认锁定，按需限时放行）：

```sh
# 将已有控制端切为临时访问模式（立即锁定并断开现有会话）
lanx peers mode <peer> temporary

# 在目标机显式开窗（默认 30m；窗口内再次执行可无感续期）
lanx peers allow <peer> --for 30m

# 查看设备访问模式与剩余放行时间
lanx peers list
lanx daemon status

# 提前关窗（立即断开活跃会话并终止受管任务）
lanx peers lock <peer>
```

临时放行窗口仅存 daemon 内存（重启自动归零锁定），并同时约束墙上时钟与单调时钟，电脑合盖休眠不会延长有效期。

### 3. 日常使用

```sh
# 查看已配对设备与在线状态
lanx devices
lanx status workstation

# 远端命令执行（所有本地参数写在 <device> 之前，<device> 之后原样透传）
lanx run workstation uname -a
lanx run --timeout 30s workstation git -C /repo status --short
lanx run -s workstation 'ps aux | grep python'
lanx run -l -s workstation 'command -v uv'
lanx run -f ./build.sh workstation

# 后台托管任务（客户端断开不影响执行）
lanx run -d --request-id build-42 workstation make -j8
lanx jobs list workstation
lanx jobs status workstation build-42
lanx jobs logs workstation build-42
lanx jobs kill workstation build-42

# 交互式登录 PTY 终端（输入 ~. 断开）
lanx shell workstation

# 端到端 SHA-256 校验文件传输（-n 原子不覆盖）
lanx cp ./artifact.tar.gz workstation:~/artifact.tar.gz
lanx cp -n workstation:~/artifact.tar.gz ./artifact.tar.gz

# 持久化回环端口转发（随本地 daemon 重启自动恢复）
lanx forward add workstation 18000:8000
lanx forward list
lanx forward remove 18000
lanx forward run workstation 18000:8000   # 仅前台运行
```

## 抗 IP 漂移自动找回原理

按设备名调用时（不传 `--addr`）：

1. 优先尝试缓存地址（`150ms` 先发优势）；
2. 不可达时查询 mDNS（`<device_id>._lanx._tcp.local.`）；
3. 若 mDNS 跨不过网段（如虚拟机 NAT），在上次记忆的私网 IPv4 `/24` 内按原末段由近及远并发探活，并对同一设备的并发连接做单飞合并（防止转发场景触发扫网风暴）；
4. 每次探活都走真实 1-RTT **Noise_IK** 公钥握手——非目标主机直接静默失败、不泄露凭证，只有验身成功的地址才会写回 `devices.json`。

## 许可证

[MIT](LICENSE)
