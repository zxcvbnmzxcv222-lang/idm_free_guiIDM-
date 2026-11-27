#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IDM 免费化工具 - 图形界面版
复用 idm_free.py 核心逻辑，提供 tkinter GUI。
功能：一键执行 / 查看状态 / 扫描签名 / 一键回滚 / 编辑配置
"""
from __future__ import annotations

import ctypes
import os
import queue
import sys
import threading
import traceback
from pathlib import Path
from typing import Any, Callable, Dict

import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

import idm_free as core


class QueueWriter:
    """线程安全的 stdout 重定向：写入队列，由主线程轮询显示。"""

    def __init__(self, q: "queue.Queue[str]"):
        self.q = q

    def write(self, s: str) -> None:
        if s:
            self.q.put(s)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


class App:
    def __init__(self, root: tk.Tk, config_path: Path):
        self.root = root
        self.config_path = config_path
        self.q: "queue.Queue[str]" = queue.Queue()
        self.busy = False

        self._build_ui()
        self._poll_queue()
        self._refresh_status()

    # ---------- UI 构建 ----------
    def _build_ui(self) -> None:
        r = self.root
        r.title("IDM 免费化工具 v1.0")
        r.geometry("780x600")
        r.minsize(680, 520)

        style = ttk.Style()
        style.configure("TLabel", font=("Microsoft YaHei UI", 10))
        style.configure("Header.TLabel", font=("Microsoft YaHei UI", 14, "bold"))
        style.configure("Info.TLabel", font=("Microsoft YaHei UI", 9), foreground="#555555")

        # 顶部标题
        top = ttk.Frame(r, padding=(16, 12, 16, 6))
        top.pack(fill=tk.X)
        ttk.Label(top, text="IDM 免费化工具", style="Header.TLabel").pack(anchor=tk.W)
        ttk.Label(top, text="本地授权样本补丁器  ·  IDMan.exe 6.43.18.1 (x86)",
                  style="Info.TLabel").pack(anchor=tk.W, pady=(2, 0))

        # 信息卡片
        card = ttk.LabelFrame(r, text="目标信息", padding=(14, 10))
        card.pack(fill=tk.X, padx=16, pady=6)
        self.lbl_install = ttk.Label(card, text="安装目录: 检测中...")
        self.lbl_install.pack(anchor=tk.W, pady=1)
        self.lbl_file = ttk.Label(card, text="文件状态: -")
        self.lbl_file.pack(anchor=tk.W, pady=1)
        self.lbl_sig = ttk.Label(card, text="签名: -")
        self.lbl_sig.pack(anchor=tk.W, pady=1)
        self.lbl_cfg = ttk.Label(card, text=f"配置: {self.config_path}", style="Info.TLabel")
        self.lbl_cfg.pack(anchor=tk.W, pady=(4, 0))

        # 按钮区
        btns = ttk.Frame(r, padding=(16, 8))
        btns.pack(fill=tk.X)
        self.btn_apply = tk.Button(
            btns, text="一键执行", command=self._on_apply,
            bg="#1d4ed8", fg="#ffffff", activebackground="#1e40af",
            activeforeground="#ffffff", relief=tk.FLAT,
            font=("Microsoft YaHei UI", 10, "bold"), width=12, height=2,
            cursor="hand2",
        )
        self.btn_apply.grid(row=0, column=0, padx=(0, 8), pady=4)
        self.btn_status = ttk.Button(btns, text="查看状态", command=self._on_status, width=12)
        self.btn_status.grid(row=0, column=1, padx=4, pady=4)
        self.btn_scan = ttk.Button(btns, text="扫描签名", command=self._on_scan, width=12)
        self.btn_scan.grid(row=0, column=2, padx=4, pady=4)
        self.btn_restore = ttk.Button(btns, text="一键回滚", command=self._on_restore, width=12)
        self.btn_restore.grid(row=0, column=3, padx=4, pady=4)
        self.btn_edit = ttk.Button(btns, text="编辑配置", command=self._on_edit, width=12)
        self.btn_edit.grid(row=1, column=0, padx=(0, 8), pady=4)
        self.btn_exit = ttk.Button(btns, text="退出", command=r.quit, width=12)
        self.btn_exit.grid(row=1, column=1, padx=4, pady=4)

        # 日志区
        logf = ttk.LabelFrame(r, text="执行日志", padding=(10, 8))
        logf.pack(fill=tk.BOTH, expand=True, padx=16, pady=6)
        self.txt = scrolledtext.ScrolledText(
            logf, wrap=tk.WORD, font=("Consolas", 10),
            bg="#fafafa", fg="#222222", insertbackground="#222222",
        )
        self.txt.pack(fill=tk.BOTH, expand=True)
        self.txt.configure(state="disabled")

        # 状态栏
        self.var_status = tk.StringVar(value="就绪")
        bar = ttk.Frame(r, padding=(16, 8))
        bar.pack(fill=tk.X)
        ttk.Label(bar, textvariable=self.var_status).pack(side=tk.LEFT)
        ttk.Label(bar, text="IDM 6.43 · 管理员权限运行时可写入 Program Files",
                  style="Info.TLabel").pack(side=tk.RIGHT)

    # ---------- 日志与状态 ----------
    def _append_log(self, text: str) -> None:
        self.txt.configure(state="normal")
        self.txt.insert(tk.END, text)
        self.txt.see(tk.END)
        self.txt.configure(state="disabled")

    def _poll_queue(self) -> None:
        try:
            while True:
                self._append_log(self.q.get_nowait())
        except queue.Empty:
            pass
        self.root.after(80, self._poll_queue)

    def _set_buttons(self, enabled: bool) -> None:
        state = tk.NORMAL if enabled else tk.DISABLED
        for b in (self.btn_apply, self.btn_status, self.btn_scan,
                  self.btn_restore, self.btn_edit):
            b.configure(state=state)

    def _refresh_status(self) -> None:
        try:
            cfg = core.load_config(self.config_path)
            install, exe = core.resolve_target(cfg)
            self.lbl_install.configure(text=f"安装目录: {install}")

            bak = exe.with_name(exe.name + core.BAK_SUFFIX)
            if not bak.exists():
                self.lbl_file.configure(text="文件状态: 无备份（原始文件）")
            else:
                cur = exe.read_bytes()
                orig = bak.read_bytes()
                state = "已修改（已打补丁）" if cur != orig else "原始（未打补丁）"
                self.lbl_file.configure(text=f"文件状态: {state}")

            raw = exe.read_bytes()
            patches = list(cfg.get("patches", []))
            matched = 0
            for item in patches:
                pattern, mask, _ = core.parse_aob(str(item["signature"]))
                if len(core.find_all(raw, pattern, mask)) == 1:
                    matched += 1
            self.lbl_sig.configure(text=f"签名: {matched}/{len(patches)} 唯一命中")
        except SystemExit:
            self.lbl_install.configure(text="安装目录: 未检测到 IDM")
            self.lbl_file.configure(text="文件状态: -")
            self.lbl_sig.configure(text="签名: -")
        except Exception as exc:
            self.lbl_install.configure(text=f"安装目录: 检测失败 - {exc}")

    # ---------- 任务执行 ----------
    def _run_task(self, title: str, fn: Callable[[], None]) -> None:
        if self.busy:
            messagebox.showinfo("提示", "正在执行任务，请稍候。")
            return
        self.busy = True
        self._set_buttons(False)
        self.var_status.set(f"正在{title}...")
        self.q.put(f"\n===== {title} =====\n")

        def worker() -> None:
            old_stdout = sys.stdout
            sys.stdout = QueueWriter(self.q)  # type: ignore[assignment]
            try:
                fn()
                self.q.put(f"\n[完成] {title} 执行完毕。\n")
                self.root.after(0, lambda: self.var_status.set(f"{title} 完成"))
            except SystemExit:
                self.q.put("\n[中止] 操作被中止。\n")
                self.root.after(0, lambda: self.var_status.set(f"{title} 中止"))
            except Exception as exc:
                self.q.put(f"\n[错误] {exc}\n{traceback.format_exc()}\n")
                self.root.after(0, lambda: self.var_status.set(f"{title} 失败"))
            finally:
                sys.stdout = old_stdout
                self.root.after(0, self._task_done)

        threading.Thread(target=worker, daemon=True).start()

    def _task_done(self) -> None:
        self.busy = False
        self._set_buttons(True)
        self._refresh_status()

    def _target(self) -> Dict[str, Any]:
        cfg = core.load_config(self.config_path)
        install, exe = core.resolve_target(cfg)
        return {"cfg": cfg, "install": install, "exe": exe}

    # ---------- 按钮回调 ----------
    def _on_apply(self) -> None:
        def task() -> None:
            t = self._target()
            core.cmd_apply(t["cfg"], t["exe"])
        self._run_task("一键执行", task)

    def _on_status(self) -> None:
        def task() -> None:
            t = self._target()
            core.cmd_status(t["cfg"], t["install"], t["exe"])
        self._run_task("查看状态", task)

    def _on_scan(self) -> None:
        def task() -> None:
            t = self._target()
            core.cmd_scan(t["cfg"], t["exe"])
        self._run_task("扫描签名", task)

    def _on_restore(self) -> None:
        if not messagebox.askyesno("确认回滚", "确定要恢复原始 IDMan.exe 吗？"):
            return

        def task() -> None:
            t = self._target()
            core.restore(t["exe"])
        self._run_task("一键回滚", task)

    def _on_edit(self) -> None:
        if core.IS_WIN:
            os.startfile(str(self.config_path))  # type: ignore[attr-defined]
        else:
            messagebox.showinfo("配置文件", str(self.config_path))


def ensure_admin() -> bool:
    """非管理员时以管理员身份重启自身；返回 False 表示当前进程应退出。"""
    if not core.IS_WIN or core.is_admin():
        return True
    exe = sys.executable
    params = "" if getattr(sys, "frozen", False) else f'"{Path(__file__).resolve()}"'
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, str(core.base_dir()), 1
        )
        if int(rc) > 32:
            return False
    except Exception:
        pass
    return True


def main() -> None:
    if core.IS_WIN:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    if not ensure_admin():
        return

    config_path = core.base_dir() / core.CONFIG_NAME
    if not config_path.exists():
        config_path.write_text(
            __import__("json").dumps(core.DEFAULT_CONFIG, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    root = tk.Tk()
    App(root, config_path)
    root.mainloop()


if __name__ == "__main__":
    main()
