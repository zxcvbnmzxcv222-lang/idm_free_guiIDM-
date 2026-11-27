#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IDM 免费化工具 / 本地授权样本补丁器
=====================================
运行环境: Windows + Python 3.8+
用途: 对本地授权样本做 AOB 字节补丁 + 注册表授权写入，含自动备份与一键回滚。

用法:
    python idm_free.py                    # 一键执行（结束进程 -> 备份 -> 打补丁 -> 写授权 -> 重启）
    python idm_free.py --restore          # 回滚到原始文件
    python idm_free.py --scan             # 扫描每条签名的命中偏移（逆向辅助）
    python idm_free.py --status           # 查看安装路径 / 备份状态 / 签名匹配情况
    python idm_free.py patches.json       # 指定其它配置文件

说明:
    补丁签名 (signature) 与偏移 (offset_adjust) 为版本相关占位值，
    需用 x64dbg / IDA 对本地样本定位 license CHECK_FN 后填入 patches.json。
    支持 AOB 通配符: ?? 表示任意字节。old/new 中的 ?? 表示保留原字节。
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import winreg
except ImportError:  # 非 Windows 环境
    winreg = None  # type: ignore

IS_WIN = os.name == "nt"
CONFIG_NAME = "patches.json"
BAK_SUFFIX = ".idmfree.bak"

# exe 首次运行时自动释放的默认配置（与 patches.json 内容一致）
DEFAULT_CONFIG: Dict[str, Any] = {
    "install_path": "",
    "target": "IDMan.exe",
    "processes": ["IDMan.exe", "idm.exe", "IDMIECC.exe", "IDMShellExt.exe"],
    "version_note": "针对 IDMan.exe 6.43.18.1 (x86)。注册标志 0x7C4D24：0=Full, 非0=Trial。签名含上下文保证唯一命中。",
    "patches": [
        {
            "name": "flag_patch_401E6E",
            "signature": "00 2B 75 0C 39 1D 24 4D 7C 00",
            "offset_adjust": 10,
            "old": "0F 85 0D 01 00 00",
            "new": "90 90 90 90 90 90",
            "desc": "NOP jne：flag!=0 原本跳到函数尾部，强制走 Full 功能路径",
        },
        {
            "name": "flag_patch_403739",
            "signature": "8D DE FF FF 39 1D 24 4D 7C 00",
            "offset_adjust": 10,
            "old": "0F 85 12 03 00 00",
            "new": "90 90 90 90 90 90",
            "desc": "NOP jne：强制不跳到 Trial 分支",
        },
        {
            "name": "flag_patch_403A86",
            "signature": "09 8D 4D E8 39 1D 24 4D 7C 00",
            "offset_adjust": 10,
            "old": "74 07",
            "new": "EB 07",
            "desc": "je->jmp：强制跳到 push 'Full' 分支",
        },
        {
            "name": "flag_patch_403DFA",
            "signature": "E8 A7 95 27 00 83 C4 08 85 C0 0F 84 FB 00 00 00 39 3D 24 4D 7C 00",
            "offset_adjust": 22,
            "old": "0F 85 EF 00 00 00",
            "new": "90 90 90 90 90 90",
            "desc": "NOP jne：强制走 Full 分支",
        },
    ],
    "registry": {
        "Software\\DownloadManager": {
            "FName": {"type": "sz", "value": "Internet Download Manager"},
            "LName": {"type": "sz", "value": "Registered"},
            "Email": {"type": "sz", "value": "registered@internetdownloadmanager.com"},
            "Serial": {"type": "sz", "value": "AUTO"},
            "cID": {"type": "dword", "value": 1},
            "LT": {"type": "dword", "value": 1},
        }
    },
    "restart_after": True,
}


def base_dir() -> Path:
    """exe 模式返回 exe 所在目录，脚本模式返回脚本所在目录。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


# ---------------- 日志 ----------------
def log(msg: str) -> None:
    print(f"[idm-free] {msg}", flush=True)


def die(msg: str) -> None:
    print(f"[idm-free][ERROR] {msg}", file=sys.stderr, flush=True)
    sys.exit(1)


# ---------------- 权限 / 进程 ----------------
def is_admin() -> bool:
    if not IS_WIN:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def ensure_admin() -> None:
    """需要写 Program Files 时自动请求 UAC 提权，重启自身。"""
    if not IS_WIN or is_admin():
        return
    exe = sys.executable
    params = " ".join(f'"{a}"' for a in sys.argv[1:])
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, str(base_dir()), 1
        )
        if int(rc) > 32:
            log("已请求管理员权限，正在以管理员身份重启...")
            sys.exit(0)
    except Exception as exc:
        log(f"自动提权失败: {exc}")
    log("警告: 未获得管理员权限，写入 Program Files 可能失败")


def kill_processes(names: List[str]) -> None:
    if not IS_WIN:
        return
    for name in names:
        subprocess.run(
            ["taskkill", "/F", "/IM", name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    log("已结束 IDM 相关进程")


# ---------------- 定位安装目录 ----------------
def find_idm_install() -> Optional[Path]:
    candidates: List[Path] = []

    if IS_WIN and winreg is not None:
        uninstall_keys = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Internet Download Manager"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Internet Download Manager"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Internet Download Manager"),
        ]
        for hive, sub in uninstall_keys:
            try:
                key = winreg.OpenKey(hive, sub)
            except OSError:
                continue
            try:
                for value in ("InstallLocation", "DisplayIcon"):
                    try:
                        raw, _ = winreg.QueryValueEx(key, value)
                    except OSError:
                        continue
                    if not raw:
                        continue
                    path = Path(str(raw))
                    if value == "DisplayIcon":
                        path = path.parent
                    candidates.append(path)
            finally:
                winreg.CloseKey(key)

        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"SOFTWARE\DownloadManager")
            try:
                raw, _ = winreg.QueryValueEx(key, "Path")
                if raw:
                    candidates.append(Path(str(raw)))
            except OSError:
                pass
            finally:
                winreg.CloseKey(key)
        except OSError:
            pass

    prog = os.environ.get("ProgramFiles", r"C:\Program Files")
    prog86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    for base in (prog, prog86):
        candidates.append(Path(base) / "Internet Download Manager")
        candidates.append(Path(base) / "IDM")

    for path in candidates:
        path = path.expanduser()
        if (path / "IDMan.exe").exists() or (path / "idm.exe").exists():
            return path
    return None


# ---------------- AOB 引擎 ----------------
def parse_aob(signature: str) -> Tuple[bytes, bytes, int]:
    tokens = signature.replace(",", " ").replace("|", " ").split()
    data = bytearray()
    mask = bytearray()
    concrete = 0
    for token in tokens:
        token = token.strip()
        if token in ("?", "??", "*", "**"):
            data.append(0)
            mask.append(0)
        else:
            data.append(int(token, 16))
            mask.append(1)
            concrete += 1
    if concrete < 4:
        raise ValueError("签名至少需要 4 个确定字节，否则匹配范围过大")
    return bytes(data), bytes(mask), concrete


def hex_or_wild(text: str) -> Tuple[bytes, bytes]:
    tokens = text.replace(",", " ").split()
    data = bytearray()
    mask = bytearray()
    for token in tokens:
        token = token.strip()
        if token in ("?", "??", "*", "**"):
            data.append(0)
            mask.append(0)
        else:
            data.append(int(token, 16))
            mask.append(1)
    return bytes(data), bytes(mask)


def find_all(data: bytes, pattern: bytes, mask: bytes) -> List[int]:
    n = len(pattern)
    hits: List[int] = []
    if n == 0 or n > len(data):
        return hits
    anchor = next((i for i, m in enumerate(mask) if m), 0)
    anchor_byte = pattern[anchor]
    for i in range(0, len(data) - n + 1):
        if data[i + anchor] != anchor_byte:
            continue
        for j in range(n):
            if mask[j] and data[i + j] != pattern[j]:
                break
        else:
            hits.append(i)
    return hits


# ---------------- 备份 / 回滚 ----------------
def backup(exe: Path) -> Path:
    bak = exe.with_name(exe.name + BAK_SUFFIX)
    if not bak.exists():
        shutil.copy2(exe, bak)
        digest = hashlib.sha256(bak.read_bytes()).hexdigest()[:16]
        log(f"已备份 -> {bak.name} (sha256:{digest})")
    else:
        log(f"备份已存在 -> {bak.name}")
    return bak


def restore(exe: Path) -> None:
    bak = exe.with_name(exe.name + BAK_SUFFIX)
    if not bak.exists():
        die(f"未找到备份文件: {bak}")
    ensure_admin()
    kill_processes(["IDMan.exe", "idm.exe", "IDMIECC.exe"])
    shutil.copy2(bak, exe)
    log(f"已回滚: {exe.name}")


# ---------------- 二进制补丁 ----------------
def patch_binary(exe: Path, patches: List[Dict[str, Any]]) -> None:
    raw = exe.read_bytes()
    buf = bytearray(raw)

    for item in patches:
        name = str(item.get("name", "unnamed"))
        pattern, mask, _ = parse_aob(str(item["signature"]))
        hits = find_all(bytes(buf), pattern, mask)
        if len(hits) != 1:
            die(
                f"补丁 {name}: 期望唯一匹配，实际 {len(hits)} 处 "
                f"{[hex(h) for h in hits[:8]]}；请调整 signature"
            )

        offset = hits[0] + int(item.get("offset_adjust", 0))
        old, old_mask = hex_or_wild(str(item["old"]))
        new, new_mask = hex_or_wild(str(item["new"]))
        if len(old) != len(new):
            die(f"补丁 {name}: old/new 长度不一致")

        actual = bytes(buf[offset:offset + len(old)])
        for j in range(len(old)):
            if old_mask[j] and actual[j] != old[j]:
                die(
                    f"补丁 {name}: 偏移 {hex(offset)} 实际字节 {actual.hex()} "
                    f"与期望 {old.hex()} 不符"
                )

        for j in range(len(new)):
            if new_mask[j]:
                buf[offset + j] = new[j]

        log(f"补丁 {name}: {hex(offset)} {actual.hex()} -> {bytes(buf[offset:offset + len(new)]).hex()}")

    exe.write_bytes(buf)
    log(f"已写入 {exe.name}: {len(raw)} -> {len(buf)} bytes")


# ---------------- 注册表授权 ----------------
def write_registry(reg_map: Dict[str, Any]) -> None:
    if not IS_WIN or winreg is None:
        log("非 Windows 环境，跳过注册表写入")
        return

    for subkey, values in reg_map.items():
        key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, str(subkey), 0, winreg.KEY_WRITE)
        try:
            for name, spec in values.items():
                kind = str(spec.get("type", "sz")).lower()
                value = spec.get("value")
                if kind in ("sz", "string"):
                    winreg.SetValueEx(key, str(name), 0, winreg.REG_SZ, str(value))
                elif kind in ("dword", "int"):
                    winreg.SetValueEx(key, str(name), 0, winreg.REG_DWORD, int(value))
                elif kind in ("bin", "binary", "hex"):
                    winreg.SetValueEx(
                        key, str(name), 0, winreg.REG_BINARY,
                        bytes.fromhex(str(value).replace(" ", "")),
                    )
                elif kind == "qword":
                    winreg.SetValueEx(key, str(name), 0, winreg.REG_QWORD, int(value))
                else:
                    die(f"未知注册表类型: {kind}")
                log(f"注册表 {subkey}\\{name} = {value}")
        finally:
            winreg.CloseKey(key)


# ---------------- 序列号生成（占位算法） ----------------
def gen_serial() -> str:
    """占位生成器：按目标版本注册算法替换本函数即可生成可校验序列号。"""
    import random
    import string

    alphabet = string.ascii_uppercase + string.digits
    return "-".join(
        "".join(random.choice(alphabet) for _ in range(4)) for _ in range(4)
    )


# ---------------- 配置 / 命令 ----------------
def load_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        die(f"缺少配置文件: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        die(f"配置文件 JSON 解析失败: {exc}")
    return {}


def resolve_target(cfg: Dict[str, Any]) -> Tuple[Path, Path]:
    configured = cfg.get("install_path")
    install = Path(str(configured)).expanduser() if configured else find_idm_install()
    if not install:
        die("未检测到 IDM 安装目录，请在 patches.json 的 install_path 中手动指定")
    exe = install / str(cfg.get("target", "IDMan.exe"))
    if not exe.exists():
        die(f"找不到主程序: {exe}")
    return install, exe


def cmd_status(cfg: Dict[str, Any], install: Path, exe: Path) -> None:
    log(f"安装目录 : {install}")
    log(f"主程序   : {exe} ({exe.stat().st_size} bytes)")
    bak = exe.with_name(exe.name + BAK_SUFFIX)
    log(f"备份文件 : {bak if bak.exists() else '无'}")
    raw = exe.read_bytes()
    for item in cfg.get("patches", []):
        pattern, mask, _ = parse_aob(str(item["signature"]))
        hits = find_all(raw, pattern, mask)
        log(f"  {item.get('name')}: {len(hits)} 处匹配")


def cmd_scan(cfg: Dict[str, Any], exe: Path) -> None:
    raw = exe.read_bytes()
    for item in cfg.get("patches", []):
        pattern, mask, _ = parse_aob(str(item["signature"]))
        hits = find_all(raw, pattern, mask)
        log(f"{item.get('name')}: {len(hits)} hit(s) -> {[hex(h) for h in hits[:20]]}")


def cmd_apply(cfg: Dict[str, Any], exe: Path) -> None:
    ensure_admin()

    kill_processes([str(n) for n in cfg.get("processes", ["IDMan.exe", "idm.exe"])])
    backup(exe)

    registry = json.loads(json.dumps(cfg.get("registry", {})))
    for _subkey, values in registry.items():
        for _name, spec in values.items():
            value = str(spec.get("value", ""))
            if value.upper().startswith("XXXX") or value.upper() == "AUTO":
                spec["value"] = gen_serial()
    write_registry(registry)

    patch_binary(exe, list(cfg.get("patches", [])))

    if cfg.get("restart_after", True):
        try:
            subprocess.Popen([str(exe)], cwd=str(exe.parent))
            log("已重新启动 IDM")
        except OSError as exc:
            log(f"自动启动失败，请手动运行: {exc}")


def interactive_menu(config_path: Path) -> None:
    """双击 exe 时显示交互菜单，避免直接执行补丁。"""
    while True:
        print()
        print("=" * 60)
        print("  IDM 本地授权样本补丁器   配置: " + config_path.name)
        print("=" * 60)
        print("  [1] 一键执行   - 结束进程 / 备份 / 打补丁 / 写授权 / 重启")
        print("  [2] 查看状态   - 安装路径 / 备份 / 签名匹配")
        print("  [3] 扫描签名   - 列出每条签名的命中偏移")
        print("  [4] 一键回滚   - 恢复原始文件")
        print("  [5] 编辑配置   - 用记事本打开 patches.json")
        print("  [0] 退出")
        print("-" * 60)
        try:
            choice = input("  请输入选项: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        try:
            if choice == "0":
                return
            elif choice == "5":
                if IS_WIN:
                    os.startfile(str(config_path))  # type: ignore[attr-defined]
                else:
                    log(f"请手动编辑: {config_path}")
            elif choice in ("1", "2", "3", "4"):
                cfg = load_config(config_path)
                install, exe = resolve_target(cfg)
                if choice == "1":
                    cmd_apply(cfg, exe)
                elif choice == "2":
                    cmd_status(cfg, install, exe)
                elif choice == "3":
                    cmd_scan(cfg, exe)
                elif choice == "4":
                    restore(exe)
            else:
                print("  无效选项，请重试")
        except SystemExit:
            pass
        except Exception as exc:
            print(f"  [ERROR] {exc}")

        if choice != "0":
            try:
                input("\n  按 Enter 继续...")
            except (EOFError, KeyboardInterrupt):
                print()
                return


def main() -> None:
    if IS_WIN:
        try:
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        except Exception:
            pass
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = argparse.ArgumentParser(description="IDM 本地授权样本补丁器")
    parser.add_argument("config", nargs="?", default=CONFIG_NAME, help="补丁配置 JSON 路径")
    parser.add_argument("--restore", action="store_true", help="从备份回滚原始文件")
    parser.add_argument("--scan", action="store_true", help="扫描签名命中偏移")
    parser.add_argument("--status", action="store_true", help="查看安装与补丁状态")
    args = parser.parse_args()

    given = Path(args.config).expanduser()
    config_path = given.resolve() if given.is_absolute() else (base_dir() / given).resolve()
    if not config_path.exists():
        config_path.write_text(
            json.dumps(DEFAULT_CONFIG, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        log(f"已生成默认配置: {config_path}")

    if len(sys.argv) == 1:
        interactive_menu(config_path)
        return

    cfg = load_config(config_path)
    install, exe = resolve_target(cfg)

    if args.restore:
        restore(exe)
    elif args.scan:
        cmd_scan(cfg, exe)
    elif args.status:
        cmd_status(cfg, install, exe)
    else:
        cmd_apply(cfg, exe)


if __name__ == "__main__":
    main()
