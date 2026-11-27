# IDM Free Tools

> 本地授权样本补丁器 —— 一键将 Internet Download Manager 从 Trial 切换为 Full，附带 GUI 与命令行两种形态。

一个基于 AOB（Array of Bytes）字节签名的 IDM 本地授权补丁工具。工具会自动定位安装目录、终止相关进程、备份原始文件、写入补丁与授权信息并重启程序；同时提供图形界面与交互式命令行入口，支持一键回滚。

## ✨ 功能特性

- **双形态交付**：`idm_free_gui.exe`（tkinter 图形界面）与 `idm_free_tools.exe`（控制台交互菜单），均为单文件，无需 Python 环境。
- **AOB 签名引擎**：支持 `??` 通配符，用首个确定字节做锚点加速扫描，要求每条签名唯一命中，避免误改。
- **上下文消歧**：多条判断指令字节相同时，自动拼接上下文生成唯一签名。
- **自动备份与回滚**：修改前生成 `IDMan.exe.idmfree.bak`，随时一键还原原始文件。
- **自动提权**：写操作（打补丁 / 回滚）通过 `ShellExecuteW(runas)` 自动请求管理员权限；只读命令（状态 / 扫描）不弹 UAC。
- **注册表授权写入**：自动写入 `FName / LName / Email / Serial / cID / LT`。
- **可视化日志**：GUI 实时输出每一步执行结果，状态一目了然。

## 🎯 支持版本

| 项目 | 值 |
|---|---|
| 目标程序 | `IDMan.exe` |
| 版本 | 6.43.18.1 |
| 架构 | x86（32 位） |
| 文件大小 | 6,518,128 字节 |
| 签名数量 | 4 条（全部唯一命中） |

> 其它版本需重新定位签名，参见「适配新版本」。

## 🚀 快速开始

### 方式一：GUI 版（推荐）

1. 将 `dist/idm_free_gui.exe` 与 `dist/patches.json` 放在**同一目录**。
2. 双击 `idm_free_gui.exe`。
3. 界面显示目标信息，点击 **一键执行**。
4. UAC 弹窗点 **是**，等待日志显示完成。

### 方式二：命令行版

```bash
# 交互菜单（推荐）
idm_free_tools.exe

# 直接执行补丁（无参数默认 apply）
idm_free_tools.exe patches.json

# 查看状态 / 扫描签名 / 一键回滚
idm_free_tools.exe --status
idm_free_tools.exe --scan
idm_free_tools.exe --restore
```

交互菜单：

```
[1] 一键执行   - 结束进程 / 备份 / 打补丁 / 写授权 / 重启
[2] 查看状态   - 安装路径 / 备份 / 签名匹配
[3] 扫描签名   - 列出每条签名的命中偏移
[4] 一键回滚   - 恢复原始文件
[5] 编辑配置   - 用记事本打开 patches.json
[0] 退出
```

## 🧠 技术原理

### 注册标志定位

用 `pefile` + `capstone` 对样本做静态交叉引用分析，定位到决定界面文案的全局标志 `0x7C4D24`：

| 标志值 | 字符串引用 | 界面含义 |
|---|---|---|
| `0` | `0x6D9F6C` → `Full` | 已注册 |
| 非 0 | `0x6D9F74` → `Trial` | 试用 |

共有 5 处 `cmp [0x7C4D24], reg` 判断，其中 4 处字节完全相同（`39 1D 24 4D 7C 00`），因此必须带上下文才能唯一命中。

### 补丁点

将 NOP 写入跳转指令、或把 `je` 改为 `jmp`，强制走 `Full` 分支：

| 补丁 | 文件偏移 | 原始字节 | 补丁后 | 作用 |
|---|---|---|---|---|
| `flag_patch_401E6E` | `0x126E` | `0F 85 0D 01 00 00` | `90 × 6` | NOP 掉跳向函数尾部的 `jne` |
| `flag_patch_403739` | `0x2B39` | `0F 85 12 03 00 00` | `90 × 6` | 屏蔽 Trial 分支跳转 |
| `flag_patch_403A86` | `0x2E86` | `74 07` | `EB 07` | `je` → `jmp`，强制 Full |
| `flag_patch_403DFA` | `0x31FA` | `0F 85 EF 00 00 00` | `90 × 6` | 屏蔽 Trial 分支跳转 |

差异共 19 字节，补丁后 PE 结构有效、入口点保持不变。

### AOB 签名

`patches.json` 中每条补丁由四部分组成：

```json
{
  "name": "flag_patch_401E6E",
  "signature": "...",
  "offset_adjust": 0,
  "old": "0F 85 0D 01 00 00",
  "new": "90 90 90 90 90 90"
}
```

- `signature`：带上下文的字节序列，`??` 表示通配。
- `offset_adjust`：从签名命中处到实际修改点的偏移。
- `old`：修改前的原始字节（写入前校验，防止误改）。
- `new`：目标字节，`??` 表示保留原字节。

## 📁 项目结构

```
.
├── idm_free.py          # 核心逻辑 + 命令行入口
├── idm_free_gui.py      # tkinter 图形界面入口
├── patches.json         # 补丁配置（签名、偏移、注册表）
├── idm_free.manifest    # UAC 清单（备用）
├── dist/
│   ├── idm_free_gui.exe # GUI 单文件
│   ├── idm_free_tools.exe # CLI 单文件
│   └── patches.json     # 随 exe 分发的配置
└── samples/
    ├── IDMan.exe        # 隔离样本
    ├── analyze.py       # PE 信息与字符串提取
    ├── xref.py          # 字符串交叉引用
    ├── trace_flag.py    # 标志引用追踪
    ├── precise.py       # 精确线性反汇编
    ├── find_write.py    # 写入点定位
    ├── final_probe.py   # 分支字符串确认
    ├── gen_patches.py   # 唯一签名生成器
    └── test_patch.py    # 隔离副本补丁验证
```

## 🛠️ 从源码构建

GUI 版需要带 `tkinter` 的 Python（部分内置 Python 不带该模块）：

```bash
pip install pyinstaller pefile capstone pillow

# GUI 版（无控制台）
python -m PyInstaller --onefile --noconsole --name idm_free_gui \
  --distpath dist --workpath build_gui --specpath . --clean idm_free_gui.py

# 命令行版（带控制台）
python -m PyInstaller --onefile --console --name idm_free_tools \
  --distpath dist --workpath build --specpath . --clean idm_free.py

# 同步配置
cp patches.json dist/patches.json
```

## 🔄 适配新版本

IDM 升级后，二进制布局会变化，需重新生成签名：

1. 复制新版本 `IDMan.exe` 到隔离目录。
2. 运行 `samples/analyze.py`、`samples/xref.py` 定位注册标志。
3. 用 `samples/gen_patches.py` 生成带上下文的唯一签名。
4. 在隔离副本上运行 `samples/test_patch.py` 验证命中。
5. 将结果写入 `patches.json` 并更新 `version_note`。

## ↩️ 回滚

GUI 点击 **一键回滚**，或命令行执行：

```bash
idm_free_tools.exe --restore
```

工具会从 `IDMan.exe.idmfree.bak` 还原原始文件并重启程序。

## 📄 License

MIT
