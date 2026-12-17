# DWRoot 项目交接文档

> **项目目标**：把 DFRoot（基于 DirtyFrag/CVE-2026-43284 的安卓免解锁 BL 临时 root 工具）移植为基于 **DirtyWrap（CVE-2026-145930，kTLS page-cache 写）** 的版本，命名为 **DWRoot**，并将 SU 方案替换为 **SukiSU Nova v3.0.0**（完整能力），在 OPPO PKB110 上实现"锁 BL 状态下的当次开机 root + SukiSU Nova 管理器可用"。
>
> 交接时间：2026-12-17。本文档面向接手的 agent，假设零上下文。

---

## 1. 背景与已验证结论（不要重复验证，直接采信）

### 1.1 漏洞

- **DirtyWrap（CVE-2026-145930）**：Linux 内核 kTLS（`net/tls/tls_sw.c`）sk_msg copy cursor 回绕 → splice 进 TLS record 的只读文件页缓存可被 send() 覆写。影响 v4.20 ~ 修复版（6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9 之前）。
- 写完全在内存页缓存，不落盘、不置脏页；**重启或 drop_caches 即恢复**，不改变磁盘，无变砖风险（这是整个项目安全性的基础）。
- 上游 writeup：https://agus.red/DirtyWrap ；官方 Python PoC：https://github.com/agusnicco/DirtyWrap

### 1.2 目标设备（主要测试机）

| 项 | 值 |
|---|---|
| 型号 | OPPO PKB110（Android 17，安全补丁 2026-11-01） |
| 内核 | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k`（**受影响范围内**，6.6.118 < 6.6.165） |
| KMI | **android15-6.6**（关键：SukiSU/KernelSU 官方预编译模块直接匹配） |
| CONFIG_TLS | `=m`，且 tls 模块已在 `/proc/modules` 中加载（shell 用户可直接 setsockopt 启用 kTLS，SELinux Enforcing 下不拦截） |
| su / python | 原厂均无 |
| adb 设备 ID | `OZRCWWQSMNAQEIFE`（注意：`adb devices` 里还有个 offline 的 emulator-5556，所有 adb 命令必须 `adb -s OZRCWWQSMNAQEIFE ...` 或 `adb -d ...`） |

### 1.3 已完成的实测（2026-12-17）

用自研 C 版 PoC（见 §4.2）在真机验证：

1. shell 用户（uid=2000）对自身文件页缓存覆写成功 —— deterministic route（`splice_to_socket` 路径，内核 ≥6.5）一次成功。
2. **对 root 所有、只读分区的 `/system/etc/NOTICE.xml.gz` 页缓存覆写成功**（普通 `touch` 写它报 `Read-only file system`），读回显示 `DIRTYWRAP_PAGE_CACHE_WRITE_OK!`。**越权写原语在目标机上完全成立**。

### 1.4 对照机（已排除）

vivo V2359A（Android 16，6.1.145-android14）：`# CONFIG_TLS is not set`，kTLS 未编译进内核，**天然免疫**，放弃。

### 1.5 为什么 DirtyWrap 不能直接装 SukiSU（但可以通过 DFRoot 路线实现）

- 漏洞只给"易失内存写"，SukiSU 官方 LKM 安装需要改 boot 镜像 → 锁 BL 设备 AVB 验签失败无法开机。**持久化装不了**。
- 但同族漏洞 DirtyFrag 的开源工具 **DFRoot**（https://github.com/diabl0w/DFRoot，GPL-2.0，1.4k star）已把完整链路做出来：page-cache 写 → 临时 root → insmod 自定义 .ko（关 SELinux）→ `ksud late-load` 运行期挂载 KernelSU。**重启失效但每次开机可重跑**。
- DWRoot = DFRoot 的 fork，替换最底层写原语为 DirtyWrap（其余链路复用），SU 管理器换 SukiSU Nova。

---

## 2. 仓库与环境

| 项 | 值 |
|---|---|
| Fork 仓库 | https://github.com/VoidInTheShell/DWRoot （fork 自 diabl0w/DFRoot，upstream 已加） |
| 本地路径 | `C:\0.01.Project\DWRoot` |
| 已下载的 SukiSU 资产 | `C:\Users\27323\DirtyWrap\sukisu\`：`SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk`、`ksud-aarch64-linux-android`（v3.0.0，8.7MB）、`lkm-aarch64-android15-6.6_kernelsu.ko` |
| DirtyWrap PoC | `C:\Users\27323\DirtyWrap\dirtywrap_poc.c`（源码）、`dirtywrap_poc`（已编译静态 aarch64）、`DirtyWrap.py`（官方原版） |
| 交叉编译服务器 | SSH MCP 连接名 `yqh610devserver`（Zorin OS x86_64，免密 sudo，已装 `gcc-aarch64-linux-gnu`）。Windows 本机无 NDK/clang。 |
| gh 账号 | VoidInTheShell（已登录，gh 要在沙箱外执行） |
| 手机已推文件 | `/data/local/tmp/dirtywrap_poc`、`/data/local/tmp/dw_target.bin`、`/data/local/tmp/ksud`（SukiSU v3.0.0 ksud） |

---

## 3. DFRoot 架构分析（已读码确认，直接采信）

### 3.1 整体链路（app/src/main/jni/）

```
ExploitRunner.java
  → IpSecManager 建 AES-CBC ESP transform（DirtyFrag 的写原语环境）
  → 执行 libdfroot.so (exp.c)
      → splicehelper.c：经 crash_dump64 域桥接读写 vendor_file 标签文件
      → 把 shellcode（libcxx.S）补丁进 libc++.so 页缓存
        钩点：std::ostream::sentry::sentry() (_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE6sentryC1ERS3_)
      → createOrphanProcess() 双 fork 造孤儿 → init(tid=1, uid=0) 回收时触发钩子
      → shellcode 检查 getuid()==0 && gettid()==1 → 建 /dev/df 一次性锁
        → 孙子进程写 u:r:vendor_modprobe:s0 到 /proc/self/attr/exec
        → exec /vendor/bin/insmod <dfroot.ko 写入的 vendor_file>
  → lkm/dfroot.c（.ko 入口，vendor_modprobe 域，uid=0）
      → 写 selinux_state 关 SELinux（全局 permissive）
      → kprobes 绕过 DEFEX（三星）
      → call_usermodehelper 跑 bootstrap（bootstrap.c）
  → bootstrap.c
      → 读 /data/user_de/0/df.root/shared_prefs/dfroot.xml 拿 su_manager 包名和开关
      → 执行 /data/user_de/0/df.root/ksud late-load --package-name <管理器包名>
      → 可选 soft-reboot
```

### 3.2 SU 管理器对接点（要改的就这几个文件）

| 文件 | 现状 | 说明 |
|---|---|---|
| `app/src/main/java/df/root/MainActivity.java` | 扫描已安装应用，`hasKsud()` 精确匹配 `nativeLibraryDir/libksud.so` | SukiSU Nova APK 把 ksud **随机化命名**（v3.0.0 里叫 `liblaapkjdiji.so`），精确匹配会找不到 → 必须改 |
| `app/src/main/java/df/root/ExploitRunner.java` | `stageAssets()` 从管理器 APK 抠 `libksud.so` 到应用目录改名 `ksud` | 改为捆绑官方独立 ksud 到 DWRoot assets（更稳，不受随机改名影响） |
| `app/src/main/jni/bootstrap.c` | `KSUD_STAGE "/data/user_de/0/df.root/ksud"`；`run_ctx(NULL, {KSUD_STAGE, "late-load", "--package-name", su_manager, NULL})` | 包名路径 df.root→dw.root；late-load 加 `--kmi android15-6.6 --allow-shell` |
| `app/src/main/jni/exp.c` + `splicehelper.c` | DirtyFrag AES-CBC ESP 写原语 | **核心移植对象**：换 DirtyWrap kTLS 写 |

### 3.3 SukiSU Nova 已验证事实（真机跑过 `ksud --help`）

- v3.0.0 release：https://github.com/SukiSU-Nova/SukiSU-Nova/releases/tag/v3.0.0
- 预编译 LKM 覆盖 KMI：`android12-5.10 … android15-6.6 … android17-6.18`（aarch64/x86_64）→ **android15-6.6 有官方模块**。
- 独立 `ksud-aarch64-linux-android` 子命令完整（late-load、kpm、susfs、zygisk、module、boot-patch、resetprop 等 30 个，比 KernelSU 原版全）。
- `ksud late-load` 选项：`--kmi <KMI>`、`--allow-shell`、`--package-name <默认 com.sukisu.nova>`、`--magica`、`--spoof-release/--spoof-version`。
- 管理器包名：**`com.sukisu.nova`**。
- 注意：单独下载的 `lkm-...6.6_kernelsu.ko` vermagic=`6.6.127-4k-...`（我们是 6.6.118），同 KMI 下 late-load 会自行处理 vermagic（ksud 的 insmod 走 kallsyms 方式），真机验证即可；不行再试 `--spoof-release`。

---

## 4. 任务计划（与任务列表对应）

### #t6 集成 SukiSU Nova 到 DWRoot

1. 把 `ksud-aarch64-linux-android`（v3.0.0）放入 `app/src/main/assets/ksud`。
2. `ExploitRunner.java`：
   - `stageAssets()` 改为从 assets 解压自带 ksud（不再从管理器 APK 抠 lib）。
   - `hasKsud()` 检测逻辑：改为识别已知管理器包名（`com.sukisu.nova`、`me.weishu.kernelsu`、`com.rifsxd.ksunext` 等）+ 兜底扫 nativeLibraryDir 里 `lib*.so` 中体积 >4MB 的（随机改名 ksud 特征），或干脆只对白名单包名放行。
3. `MainActivity.java`：管理器列表检测同步适配（com.sukisu.nova 无 libksud.so 也要能选中）。
4. `bootstrap.c`：`KSUD_STAGE`/`PREFS_PATH` 改 `dw.root`；late-load 命令改为：
   `ksud late-load --kmi android15-6.6 --allow-shell --package-name com.sukisu.nova`
5. 全局包名 `df.root` → `dw.root`（manifest、java 包路径、bootstrap.c、BootReceiver 等）。
6. README 重写为 DWRoot + DirtyWrap。

### #t7 核心移植：DirtyFrag → DirtyWrap 写原语

- DFRoot 的写接口：经 splicehelper 把 16 字节对齐块写入目标文件页缓存（先读旧内容算 IV 再写）。
- **DirtyWrap 原语更强**：任意偏移、任意长度写（已验证 34 字节），无需 IV 计算。把 exp.c 里"写一页"的实现换成下面 §4.2 的 kTLS 流程即可；libcxx.S 钩子、dfroot.ko、bootstrap 全部不动。
- 关键复用点：DirtyWrap 覆写 libc++.so 钩点时，payload = 原内容前缀 + shellcode（钩函数开头覆写），DirtyWrap 支持从任意 file offset splice，直接对钩点地址所在页操作。
- 注意保留 DFRoot 的 crash_dump64 桥接思路（untrusted_app 读不了 vendor_file 标签文件时需要；如果只是改 libc++.so 且 app 进程自身可读，则可简化——DWRoot 是独立 app 跑在 untrusted_app 域，libc++.so 是 system_file 可读，写经漏洞无需权限，理论上不需要 crash_dump 桥；但往 vendor_file 写 dfroot.ko 时可能仍需，先保留原结构再裁剪）。

### 4.2 DirtyWrap 写原语参考实现（真机验证过的核心流程）

```
sock = socket(TCP, loopback self-connect)
setsockopt(sock, SOL_TCP=6, TCP_ULP=31, "tls")        // Android 上 tls 模块已加载，直接成功
setsockopt(sock, SOL_TLS=282, TLS_TX=1, crypto_info)  // TLS1.2 AES-GCM-128，40 字节 {0x03,0x03,0x33, 0×37}

每轮覆写 n 字节（n ≤ 一页剩余，不跨页）：
  splice(target_fd, 0, pipe_w, 0, n, 0)               // 目标文件页 → record slot0
  splice(pipe_r, 0, sock, 0, n, SPLICE_F_MORE)
  send(sp_a, 16字节填充)                                // socketpair 来 16 字节
  splice(sp_b, 0, pipe_w, 0, 16, 0)
  splice(pipe_r, 0, sock, 0, 16, SPLICE_F_MORE)        // 占 tag 位 → 下次 clone 合并 entry
  send(sock, payload, n, MSG_MORE)                     // ★ cursor 回绕 → 写到 slot0 = 文件页缓存
  send(sock, "Z", 1, 0); recv(..., MSG_DONTWAIT)       // flush record + 排空
  pread 校验；无进展则重试（本机一次成功）
```

完整代码：`C:\Users\27323\DirtyWrap\dirtywrap_poc.c`（aarch64 静态编译在 yqh610devserver 上完成：`aarch64-linux-gnu-gcc -O2 -static`）。

### #t8 构建与真机测试

1. gradle 构建 APK（Windows 本机，JDK+Android SDK 情况待查；lkm/dfroot.c 的 .ko 构建需在 yqh610devserver 或 NDK 环境，参考 lkm/Makefile 和根 Makefile）。
2. 手机装 DWRoot APK + SukiSU Nova 管理器 APK。
3. 跑 exploit → 验证：`/system/bin/su -c id` 返回 `uid=0(root)`、SukiSU Nova 管理器显示"工作中"、模块/KPM 功能可用。
4. 验收后写使用文档（重启恢复、开机自启重跑、风险提示）。

---

## 5. 风险与注意事项

- **严禁 kill 提权后的驻留进程**（如有）：伪造 cred 在进程内存里，强杀会 put_cred 异常 → kernel panic。
- libc++.so 被钩期间，所有用 C++ ostream 的进程都会经过 shellcode（有 uid/tid 检查 + /dev/df 一次性锁，但异常仍可能软重启）。重启即完全恢复。
- 一切修改不落盘；任何异常状态重启手机即恢复原状。
- DFRoot FAQ 提示的坑：'Log buffer size = Off' 会导致失败（开发者选项里改掉）；模块装坏导致无法启动 root 时用 "Disable KSU Modules" 开关。
- 测试完提醒用户重启手机清理页缓存。
- 上游 DFRoot 是 GPL-2.0，DWRoot 保持 GPL-2.0 并保留 credits。

## 6. 参考链接

- DirtyWrap writeup: https://agus.red/DirtyWrap ；PoC: https://github.com/agusnicco/DirtyWrap
- DFRoot 上游: https://github.com/diabl0w/DFRoot （Exploit chain 细节见其 README）
- SukiSU Nova: https://github.com/SukiSU-Nova/SukiSU-Nova ；文档 https://sukisu.org/zh/guide/installation
- 同族/同类临时 root 参考: https://github.com/fynks/awesome-temporary-root ；https://github.com/lokey0905/rootWithoutUnlockBootloaderList
- DirtyFrag 分析报告（DFRoot 原理）: DFRoot README "How it works" 一节
