# DWRoot 目标架构（用户确认版）

## 目标
一键自动化为支持设备获取**当次开机临时 root**，并安装 SU 管理器；重启后可一键/自动重跑。
- **双漏洞引擎**：DirtyWrap（CVE-2026-145930，kTLS）+ DirtyFrag（CVE-2026-43284，ESP/XFRM），自动检测可用引擎，也可手动指定。
- **双 SU 框架**：SukiSU Nova（默认，完整能力）/ KernelSU（可选），管理器 APK 由工具推送并以 root `pm install` 安装（绕过 OPPO 等厂商安装器 UI）。
- **双前端**：Android APK（沿用 DFRoot 应用架构）+ Windows GUI（adb 驱动，支持 USB 与无线 adb）。

## 分层
```
前端 A: Android APK (app/, 自 DFRoot 移植)
前端 B: Windows GUI (win/, .NET + adb.exe; adb connect 支持无线)
        │  共同调用设备端统一二进制 dwroot（静态 aarch64）
        ▼
设备端核心 (device/)
  exp_common.c  patch_hook/patch_ko/patch_helper/orphan trigger/markers (来自 DFRoot)
  exp_dw.c      DirtyWrap 写原语（kTLS splice_to_socket，概率性写入→自动重试）
  exp_df.c      DirtyFrag 写原语（ESP AES-CBC，保留原版）
  main: --engine=auto|dw|df （auto: 先试 dw 的 kTLS setsockopt，失败再 df）
        --ksu=sukisu|kernelsu （写入 dwroot.conf 供 bootstrap 读取）
  splicehelper.c/syscalls.S   crash_dump64 域桥（读/ splice vendor_file）
  libcxx.S/include.inc        init tid=1 uid=0 触发 shellcode → insmod dfroot.ko
  lkm/dfroot.c                关 SELinux + oplus/defex 绕过 + umh 跑 bootstrap
  bootstrap.c                 读 /data/local/tmp/dwroot/dwroot.conf
                              → 可选执行 root.sh（pm install 管理器 APK）
                              → ksud late-load --kmi <kmi> [--allow-shell] --package-name <pkg>
  root.sh                     root 下安装 APK、收集日志
```

## 配置（dwroot.conf，key=value）
- `su_manager=com.sukisu.nova`（SukiSU）或 `me.weishu.kernelsu`（KernelSU）
- `kmi=android15-6.6`（自动从 uname 解析）
- `allow_shell=1`（adb shell 可直接 su）
- `soft_reboot=0/1`、`disable_modules=0/1`

## 资产
- assets/ksud-sukisu（v3.0.0 独立二进制，SukiSU APK 内 lib 名随机化故不依赖 APK）
- assets/ksud-kernelsu（v3.3.2 提取自 KernelSU APK 的 libksud.so）
- assets/SukiSU.apk / KernelSU.apk（管理器安装包）
- assets/ko/dfroot-<kmi>.ko（ddk 容器按 KMI 构建）

## 自动化流程（一键）
1. 检测设备：uname/model/CONFIG_TLS(tls 模块)/XFRM → 判定引擎 dw/df/none。
2. 推送 dwroot+bootstrap+ksud+conf(+APK) 到 /data/local/tmp/dwroot。
3. 运行 dwroot（概率写入内部自动重试，输出阶段标记 /dev/dfm*）。
4. bootstrap 装 APK + late-load → 验证 `su -c id` = uid0、管理器"工作中"。
5. 保存设备指纹+引擎+框架选择，重启后一键重跑（Windows 端可做开机监听自动重跑）。
```

## 当前状态
- **DirtyWrap 引擎已在 OPPO PKB110 全链路跑通并产品化**：每次运行 `dwroot` 都可重复提权（run_id 机制），自动 ksud late-load + root.sh 安装 SukiSU Nova，`su -c id` = uid0。
- **真机验证的 umh 域行为（OPPO）**：bootstrap 跑在 `u:r:oplus_shell:s0`，可执行 stage 二进制、写 /dev；**不能读 app 私有目录（DE/conf）、不能直接 pm（找不到 package service）、不能切换到 u:r:ksu:s0**。因此 KO 镜像占位符传 DW_FW/DW_RUN，可执行文件放 `nativeLibraryDir`；APK 安装经 shell/app 域 root `pm install`。
- **APK**：GitHub Actions 构建，包名 dw.root，SukiSU/KernelSU 下拉选择，一键 root + 自动装管理器。
- **KPM**（规划）：youyao666/SukiSU-KPM-Module（移植 KernelPatch loader 到 kernelsu.ko，需为 android15-6.6 构建）；备选 quanwei91/supatch（独立 kpm_host，kallsyms 运行时解析，官方支持 GKI 5.10/5.15/6.1，6.6 需适配）。
```
