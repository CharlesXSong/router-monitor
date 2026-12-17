# -*- coding: utf-8 -*-
# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "pystray",
#   "pillow",
# ]
# ///
"""
router-monitor v3 — JARVIS 风格路由器在线设备浮窗 (Windows)

数据源: SendARP 探活 + arp -a 读表 + 主机名并行反查(非阻塞, 不卡扫描循环)
免认证 / 无 stok / 永不过期。

启动: 双击本文件 (.py 已关联 Python, 自动转 pythonw 无控制台运行)。
     调试想看控制台输出: python main.py --console
依赖自举: 缺包时 uv 建隔离环境安装 PEP 723 依赖并重跑本文件。

交互: 拖动=移动  四角拖拽=整体缩放  滚轮=透明度(自动记忆)
     ✕=收托盘  右键=菜单(含透明度)  托盘右键=菜单(含透明度)
"""

import json
import os
import subprocess
import sys


def _bootstrap():
    """仅作为脚本运行时调用: 无控制台托管 + 依赖自举"""
    # 双击时 python.exe 会挂一个 cmd 窗口, 转交 pythonw.exe 托管
    if sys.executable.lower().endswith("python.exe") and "--console" not in sys.argv:
        _pw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        if os.path.exists(_pw):
            subprocess.Popen([_pw, os.path.abspath(__file__)] + sys.argv[1:])
            sys.exit(0)
    # 缺包 -> uv run 重跑自身 (--python sys.executable 保证 venv 带 tkinter)
    try:
        import pystray  # noqa: F401
        from PIL import Image  # noqa: F401
    except ImportError:
        sys.exit(subprocess.call(
            ["uv", "run", "--python", sys.executable, os.path.abspath(__file__)]
        ))


if __name__ == "__main__":
    _bootstrap()

import ctypes
import ipaddress
import math
import re
import socket
import struct
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, wait as cf_wait
from ctypes import wintypes
from queue import Queue, Empty

import tkinter as tk
import tkinter.font as tkfont

# ================= 配置 =================
POLL_SEC = 1.0            # 扫描间隔
NAME_RETRY_SEC = 45.0     # 反查失败后的重试周期
GHOST_SEC = 90.0          # 设备消失后保留"暂离"显示的时长(手机省电休眠会间歇不应答)
NEW_SEC = 30.0            # 上线/回归 N 秒内按"新设备"置顶展示
PCT_HOLD = 3.0            # 透明度读数调整后保持显示的时长
PCT_FADE = 0.8            # 透明度读数渐隐时长
UI_W = 352                # 基准宽度 (乘 zoom 后为实际宽度)
MAX_ROWS = 20             # 展示上限(双列各半, 溢出先藏幽灵行)
TWO_COL_MIN = 7           # 设备数达到此值自动切双列
ROW_H = 24
Z_MIN, Z_MAX = 0.70, 2.00
CFG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

# pythonw 无控制台, arp/route 是控制台程序, 不加此标志每次调用都会闪一个 cmd 窗口
_NO_WIN = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

# JARVIS 调色板
KEY = "#010203"           # 窗口透明色键(切角)
BG = "#060a11"
EDGE = "#1b4a5c"
CYAN = "#2ee6ff"
CYAN_D = "#0d6b82"
CYAN_G = "#0b3847"
TEXT = "#d7f4fb"
DIM = "#4d7d90"
AMBER = "#ffc14d"
GRID = "#0b1e29"
ROW_TINT = "#0b2230"


def _mix(c1: str, c2: str, t: float) -> str:
    """两色线性插值, t=0 -> c1, t=1 -> c2 (透明度读数渐隐用)"""
    t = max(0.0, min(1.0, t))
    p = lambda c: (int(c[1:3], 16), int(c[3:5], 16), int(c[5:7], 16))
    a, b = p(c1), p(c2)
    return "#%02x%02x%02x" % tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))

# ================= ARP 扫描 =================
_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
_SendARP = _iphlpapi.SendARP
_SendARP.argtypes = [wintypes.DWORD, wintypes.DWORD,
                     ctypes.POINTER(wintypes.BYTE), ctypes.POINTER(wintypes.DWORD)]
_SendARP.restype = wintypes.DWORD

_ARP_LINE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})")

_sweep_exec = ThreadPoolExecutor(max_workers=128, thread_name_prefix="arp")
_nsl_exec = ThreadPoolExecutor(max_workers=16, thread_name_prefix="nsl")


def send_arp(ip: str) -> bool:
    mac = (wintypes.BYTE * 8)()
    maclen = wintypes.DWORD(8)
    addr = struct.unpack("<I", socket.inet_aton(ip))[0]  # = inet_addr
    return _SendARP(addr, 0, mac, ctypes.byref(maclen)) == 0


def get_arp_table() -> dict:
    """解析 arp -a 输出 -> {ip: mac}，剔除广播/组播"""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True,
                            encoding="gbk", errors="ignore",
                            creationflags=_NO_WIN).stdout
    except Exception:
        return {}
    table = {}
    for ip, mac in _ARP_LINE.findall(out):
        m = mac.lower().replace("-", ":")
        if m == "ff:ff:ff:ff:ff:ff" or m.startswith("01:00:5e"):
            continue
        if ip.startswith(("224.", "239.", "255.")):
            continue
        table[ip] = m
    return table


def scan_subnet(net: ipaddress.IPv4Network) -> dict:
    """并发 SendARP 探活整段(持久线程池), 再读 ARP 表;
    有探测未完成时多等一小段并合并两次读表, 防止迟到应答被丢"""
    skip = set(local_ip_all()) | {local_ip()}   # 本机各网卡 IP 都不探
    futs = [_sweep_exec.submit(send_arp, str(h))
            for h in net.hosts() if str(h) not in skip]
    _done, pending = cf_wait(futs, timeout=4)
    table = get_arp_table()
    if pending:
        time.sleep(0.6)            # 省电设备应答慢, 给迟到应答落地时间
        table.update(get_arp_table())
    return table


def local_ip_all() -> list:
    """本机所有 IPv4 地址(含各网卡)"""
    out = set()
    try:
        out.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except Exception:
        pass
    if not out:
        try:
            for res in socket.getaddrinfo(socket.gethostname(), None,
                                          socket.AF_INET):
                out.add(res[4][0])
        except Exception:
            pass
    return sorted(out)


def local_ip() -> str:
    """取局域网本机 IP: 向网关方向 connect, 让路由选中局域网那块网卡。
    代理 TUN/VPN 下 UDP 探出口(8.8.8.8)拿到的是虚拟网卡 IP, 不能用它定位局域网。"""
    gw = detect_gateway()
    if gw:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((gw, 80))
            ip = s.getsockname()[0]
            if not ip.startswith("127."):
                return ip
        except OSError:
            pass
        finally:
            s.close()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)   # 兜底: UDP 探出口
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def detect_subnet() -> ipaddress.IPv4Network:
    """网段 = 默认网关 /24 (代理/VPN 下出口 IP 是虚拟网卡, 不能用它推网段)"""
    gw = detect_gateway()
    if gw:
        return ipaddress.ip_network(gw + "/24", strict=False)
    ip = local_ip()
    if ip.startswith("169.254."):
        ip = "192.168.31.1"  # 退路: 小米路由器网段
    return ipaddress.ip_network(ip + "/24", strict=False)


_gw_cache = None   # 网关探测结果缓存(local_ip 每轮都会调, 只缓存成功值)


def detect_gateway() -> str:
    """默认网关(路由器自身)——不算'已连接设备'。结果缓存避免每轮跑 route print"""
    global _gw_cache
    if _gw_cache:
        return _gw_cache
    try:
        out = subprocess.run(["route", "print", "-4"], capture_output=True,
                            encoding="gbk", errors="ignore",
                            creationflags=_NO_WIN).stdout
        for line in out.splitlines():
            p = line.split()
            if len(p) >= 3 and p[0] == "0.0.0.0" and p[1] == "0.0.0.0":
                if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", p[2]):
                    _gw_cache = p[2]
                    return _gw_cache
    except Exception:
        pass
    return ""


def self_mac() -> str:
    try:
        node = uuid.getnode()
        return ":".join(f"{(node >> i) & 0xff:02x}" for i in range(40, -1, -8))
    except Exception:
        return ""


# ================= 主机名反查(非阻塞) =================
_name_cache = {}   # ip -> name ("" = 反查失败)
_name_ts = {}      # ip -> 上次反查时间
_pending = set()
_name_lock = threading.Lock()


def _lookup(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0]
    except Exception:
        return ""


def _nsl_done(ip: str, fut) -> None:
    try:
        name = fut.result()
    except Exception:
        name = ""
    with _name_lock:
        _pending.discard(ip)
        _name_cache[ip] = name
        _name_ts[ip] = time.time()


def request_names(ips) -> None:
    """提交异步反查, 立即返回 —— 绝不阻塞扫描线程"""
    now = time.time()
    todo = []
    with _name_lock:
        for ip in ips:
            if ip in _pending:
                continue
            got = _name_cache.get(ip, None)
            if got:  # 已有名字
                continue
            if got == "" and now - _name_ts.get(ip, 0) < NAME_RETRY_SEC:
                continue  # 失败冷却期内不重复查
            _pending.add(ip)
            todo.append(ip)
    for ip in todo:
        fut = _nsl_exec.submit(_lookup, ip)
        fut.add_done_callback(lambda f, _ip=ip: _nsl_done(_ip, f))


def cached_names(ips) -> dict:
    with _name_lock:
        return {ip: _name_cache.get(ip, "") for ip in ips}


# ================= 扫描线程 =================
class Scanner(threading.Thread):
    def __init__(self, out_q: Queue):
        super().__init__(daemon=True)
        self.q = out_q
        self.net = detect_subnet()
        self.me = local_ip()
        self.mac = self_mac()
        self.stop = False
        self.seen = {}     # ip -> {"mac", "last", "self"}  幽灵机制的记忆

    def build_rows(self, arp: dict, now: float) -> list:
        """组装行: 在线设备 + 消失未满 GHOST_SEC 的'幽灵'行(标 ghost)
        排序: 本机 > 新上线/回归 > 在线(近上线在前, IP 兜底) > 幽灵垫底(近者在前)
        —— 截断 MAX_ROWS 时先藏幽灵, 在线设备永远露着"""
        for ip, mac in arp.items():
            prev = self.seen.get(ip)
            # 新上线或从暂离回归(断档 > 10s) -> 重新计"新设备"时钟
            if prev is None or now - prev["last"] > 10.0:
                first = now
            else:
                first = prev.get("first", now)
            self.seen[ip] = {"mac": mac, "last": now, "first": first,
                             "self": ip == self.me}
        for ip in list(self.seen):                  # 清理超龄幽灵
            if ip not in arp and now - self.seen[ip]["last"] > GHOST_SEC:
                del self.seen[ip]
        request_names(self.seen.keys())
        names = cached_names(self.seen.keys())
        others = set(local_ip_all()) - {self.me}   # 同机其他网卡 IP, 不重复展示

        def _key(ip):
            info = self.seen[ip]
            ipn = tuple(int(p) for p in ip.split("."))
            if ip == self.me:
                return (0, 0, 0, ipn)
            if ip not in arp:                       # 幽灵垫底, 最近还在线的靠前
                return (2, 0, -info["last"], ipn)
            is_new = 0 if now - info.get("first", info["last"]) < NEW_SEC else 1
            return (1, is_new, -info.get("first", info["last"]), ipn)

        rows = []
        for ip in sorted(self.seen, key=_key):
            if ip in others:
                continue
            info = self.seen[ip]
            nm = names.get(ip, "")
            if ip == self.me:
                nm = socket.gethostname() or nm or "本机"
            rows.append({
                "ip": ip,
                "mac": info["mac"],
                "name": nm or f"设备-{info['mac'][-5:].replace(':', '')}",
                "self": info["self"],
                "ghost": ip not in arp,
            })
        return rows

    def run(self):
        while not self.stop:
            try:
                arp = scan_subnet(self.net)
                arp.setdefault(self.me, self.mac)   # 本机永远在列
                rows = self.build_rows(arp, time.time())
                self.q.put(("ok", rows, time.strftime("%H:%M"),
                            str(self.net)))
            except Exception as e:
                self.q.put(("err", str(e), "", ""))
            for _ in range(int(POLL_SEC * 5)):
                if self.stop:
                    break
                time.sleep(0.2)


# ================= 浮窗 UI (JARVIS) =================
class App:
    def __init__(self, root: tk.Tk, out_q: Queue):
        self.root = root
        self.q = out_q
        self.me = local_ip()
        self.gw = detect_gateway()
        self.rows = []
        self.ts = "--:--"
        self.net = ""
        self.opacity = 0.88
        self.z = 1.0               # 整体缩放
        self._pos = None
        self._drag = None
        self._resize = None        # (corner, x0, y0, z0, win_x, win_y, w0, h0)
        self._dot = False
        self.flash = {}            # ip -> 首次出现时刻
        self.prev_ips = set()
        self._save_job = None
        self._last_geom = ""
        self._W, self._H = UI_W, 180   # 当前绘制尺寸(hit test 用)
        self._fonts_z = None           # 字体仅在 zoom 变化时重配
        self._cursor = ""
        self._wheel_t = 0.0            # 上次滚轮时刻(手势识别用)
        self._pct_t = 0.0              # 上次透明度调整时刻(0=读数隐藏)
        self._pct_job = None
        self.on_quit = None
        self.load_cfg()

        root.overrideredirect(True)
        root.attributes("-topmost", True)
        root.attributes("-transparentcolor", KEY)
        root.attributes("-alpha", self.opacity)
        root.configure(bg=KEY)

        self.f_title = tkfont.Font(family="Consolas", size=12, weight="bold")
        self.f_sub = tkfont.Font(family="Consolas", size=8)
        self.f_row = tkfont.Font(family="Consolas", size=10)
        self.f_ip = tkfont.Font(family="Consolas", size=9)
        self.f_x = tkfont.Font(family="Consolas", size=11, weight="bold")
        self.f_cn = tkfont.Font(family="Microsoft YaHei", size=8)
        self.f_cn_s = tkfont.Font(family="Microsoft YaHei", size=7, weight="bold")

        self.c = tk.Canvas(root, bg=KEY, highlightthickness=0, bd=0)
        self.c.pack(fill="both", expand=True)

        self.c.bind("<Button-1>", self._press)
        self.c.bind("<B1-Motion>", self._move)
        self.c.bind("<ButtonRelease-1>", self._release)
        self.c.bind("<Motion>", self._hover)
        root.bind("<MouseWheel>", self._wheel)

        self.menu = tk.Menu(root, tearoff=0, bg=BG, fg=TEXT,
                           activebackground=CYAN_D, activeforeground=TEXT,
                           bd=0, font=("Consolas", 9))
        self.menu.add_command(label="透明度 70%", command=lambda: self.set_opacity(0.70))
        self.menu.add_command(label="透明度 85%", command=lambda: self.set_opacity(0.85))
        self.menu.add_command(label="透明度 100%", command=lambda: self.set_opacity(1.0))
        self.menu.add_command(label="透明度 +5%", command=lambda: self.set_opacity(self.opacity + 0.05))
        self.menu.add_command(label="透明度 -5%", command=lambda: self.set_opacity(self.opacity - 0.05))
        self.menu.add_separator()
        self.menu.add_command(label="退出", command=self._menu_quit)
        self.c.bind("<Button-3>", self._popup)

        if self._pos:
            x, y = self._pos
            self.root.geometry(f"{UI_W}x180+{x}+{y}")
        else:
            x = root.winfo_screenwidth() - UI_W - 48
            self.root.geometry(f"{UI_W}x180+{x}+120")

        self.root.after(300, self._tick)
        self.root.after(700, self._anim)

    # ---------- 配置 ----------
    def load_cfg(self):
        try:
            cfg = json.load(open(CFG_PATH, encoding="utf-8"))
            self.opacity = max(0.4, min(1.0, float(cfg.get("opacity", 0.88))))
            self.z = max(Z_MIN, min(Z_MAX, float(cfg.get("zoom", 1.0))))
            self._pos = cfg.get("pos")
        except Exception:
            pass

    def save_cfg(self):
        try:
            json.dump({"opacity": self.opacity,
                       "zoom": self.z,
                       "pos": [self.root.winfo_x(), self.root.winfo_y()]},
                      open(CFG_PATH, "w", encoding="utf-8"))
        except Exception:
            pass

    def _save_later(self):
        if self._save_job:
            self.root.after_cancel(self._save_job)
        self._save_job = self.root.after(600, self.save_cfg)

    # ---------- 透明度 ----------
    def set_opacity(self, v):
        self.opacity = max(0.4, min(1.0, v))
        self.root.attributes("-alpha", self.opacity)
        self._pct_t = time.time()      # 调整 -> 读数亮起, 每次调整重置计时
        self._pct_refresh()
        if self._pct_job is None:
            self._pct_job = self.root.after(120, self._pct_tick)
        self._save_later()

    def set_opacity_async(self, v):
        """托盘线程安全入口"""
        self.root.after(0, lambda: self.set_opacity(v))

    def _pct_alpha(self) -> float:
        """读数可见度: 调整后满亮 PCT_HOLD, 再经 PCT_FADE 渐隐到 0"""
        if self._pct_t <= 0:
            return 0.0
        age = time.time() - self._pct_t
        if age >= PCT_HOLD + PCT_FADE:
            return 0.0
        if age <= PCT_HOLD:
            return 1.0
        return 1.0 - (age - PCT_HOLD) / PCT_FADE

    def _pct_refresh(self):
        """轻量刷新读数显隐/渐变(只 itemconfigure, 不触发全量重绘)"""
        a = self._pct_alpha()
        try:
            if a <= 0:
                self.c.itemconfigure("pct", state="hidden")
            else:
                self.c.itemconfigure("pct", state="normal",
                                     text=f"{int(self.opacity * 100)}%",
                                     fill=_mix(BG, DIM, a))
        except Exception:
            pass

    def _pct_tick(self):
        self._pct_job = None
        self._pct_refresh()
        a = self._pct_alpha()
        if a > 0:                      # 渐隐中快步进, 满亮期慢巡查
            self._pct_job = self.root.after(50 if a < 1 else 150, self._pct_tick)

    def _wheel(self, e):
        now = time.time()
        new_gesture = now - self._wheel_t > 0.25   # 间隔>250ms 视为新手势
        self._wheel_t = now
        # 一格(±120)按 8%; 高精度滚轮小 delta 按比例, 但手势首个事件保底 4% 立即可见
        step = 0.08 * (e.delta / 120.0)
        if new_gesture:
            step = math.copysign(max(abs(step), 0.04), e.delta or 1)
        self.set_opacity(self.opacity + step)

    # ---------- 命中区 ----------
    def _hit_close(self, x, y):
        z = self.z
        return x >= self._W - 42 * z and y <= 38 * z

    def _hit_resize(self, x, y):
        z = self.z
        t = 16 * z
        W, H = self._W, self._H
        if x <= t and y <= t:
            return "nw"
        if x >= W - t and y <= t:
            return "ne"
        if x <= t and y >= H - t:
            return "sw"
        if x >= W - t and y >= H - t:
            return "se"
        return None

    # ---------- 鼠标 ----------
    def _hover(self, e):
        cur = ""
        rz = self._hit_resize(e.x, e.y)
        if rz in ("nw", "se"):
            cur = "size_nw_se"
        elif rz in ("ne", "sw"):
            cur = "size_ne_sw"
        elif self._hit_close(e.x, e.y):
            cur = "hand2"
        if cur != self._cursor:      # 光标没变就不动, 减少无关重绘
            self._cursor = cur
            try:
                self.c.config(cursor=cur)
            except Exception:
                pass

    def _press(self, e):
        rz = self._hit_resize(e.x, e.y)
        if rz:
            self._resize = (rz, e.x_root, e.y_root, self.z,
                            self.root.winfo_x(), self.root.winfo_y(),
                            self._W, self._H)
            return
        if self._hit_close(e.x, e.y):
            self.hide()
            return
        self._drag = (e.x, e.y)

    def _move(self, e):
        if self._resize:
            corner, rx0, ry0, z0, wx, wy, w0, h0 = self._resize
            # 锚点 = 被拖角的对角, 拖动过程中保持不动
            ax = wx + (w0 if "w" in corner else 0)
            ay = wy + (h0 if "n" in corner else 0)
            d0 = math.hypot(rx0 - ax, ry0 - ay) or 1.0
            d = math.hypot(e.x_root - ax, e.y_root - ay)
            self.z = max(Z_MIN, min(Z_MAX, z0 * d / d0))
            self._draw()
            # 用重绘后的实际尺寸回正锚点
            w1, h1 = self._W, self._H
            nx = ax - (w1 if "w" in corner else 0)
            ny = ay - (h1 if "n" in corner else 0)
            self.root.geometry(f"+{int(nx)}+{int(ny)}")
        elif self._drag:
            self.root.geometry(
                f"+{e.x_root - self._drag[0]}+{e.y_root - self._drag[1]}")

    def _release(self, _e):
        if self._resize:
            self._resize = None
            self._save_later()
        self._drag = None
        self.save_cfg()

    def _popup(self, e):
        try:
            self.menu.tk_popup(e.x_root, e.y_root)
        finally:
            self.menu.grab_release()

    def _menu_quit(self):
        if self.on_quit:
            self.on_quit()

    # ---------- 显隐 ----------
    def hide(self):
        self.root.withdraw()

    def show(self):
        self.root.deiconify()
        self.root.attributes("-topmost", True)

    def toggle(self):
        # pystray 回调在非 UI 线程, 统一 marshaling 到主线程
        self.root.after(0, lambda: (
            self.hide if self.root.state() == "normal" else self.show)())

    # ---------- 数据/渲染 ----------
    def _tick(self):
        try:
            changed = False
            while True:
                try:
                    item = self.q.get_nowait()
                except Empty:
                    break
                if item[0] == "err":
                    self.ts = f"ERR {item[1][:18]}"
                    changed = True
                    continue
                _, rows, ts, net = item
                self.rows = [r for r in rows if r["ip"] != self.gw]
                self.ts = ts
                self.net = net
                now = time.time()
                ips = {r["ip"] for r in self.rows}
                for ip in ips - self.prev_ips:
                    self.flash[ip] = now
                self.prev_ips = ips
                changed = True
            if changed:               # 无新数据不重绘 (脉冲点由 _anim 负责)
                self._draw()
        except Exception:
            pass
        finally:
            self.root.after(400, self._tick)

    def _anim(self):
        try:
            self._dot = not self._dot
            self._draw()
        except Exception:
            pass
        finally:
            self.root.after(700, self._anim)

    def _draw(self):
        c = self.c
        z = self.z

        def Z(v):
            return int(round(v * z))

        # 字体随缩放 (仅 zoom 变化时重配, 每帧 configure 会触发全窗重绘抖动)
        if self._fonts_z != z:
            self._fonts_z = z
            self.f_title.configure(size=max(6, Z(12)))
            self.f_sub.configure(size=max(5, Z(8)))
            self.f_row.configure(size=max(6, Z(10)))
            self.f_ip.configure(size=max(6, Z(9)))
            self.f_x.configure(size=max(7, Z(11)))
            self.f_cn.configure(size=max(5, Z(8)))
            self.f_cn_s.configure(size=max(5, Z(7)))

        show = self.rows[:MAX_ROWS]
        more = len(self.rows) - len(show)

        # --- 布局: 名字列自适应, IP 列左对齐且留固定间距 ---
        ip_w = self.f_ip.measure("255.255.255.255")
        name_w = 1
        for r in show:
            nm = r["name"][:18]
            w = self.f_row.measure(nm)
            if r["self"]:
                w += 8 * z + self.f_cn_s.measure("本机")
            elif r.get("ghost"):
                w += 8 * z + self.f_cn_s.measure("暂离")
            name_w = max(name_w, w)
        ip_x = Z(44) + name_w + Z(20)
        col_w = int(ip_x + ip_w + Z(26))

        # 设备多时切双列(列优先填充: 高优先级在左列), 窗口不再随设备数拉长
        two = len(show) >= TWO_COL_MIN
        col_n = (len(show) + 1) // 2 if two else len(show)
        W = max(Z(UI_W), col_w * 2) if two else max(Z(UI_W), col_w)

        rows_top = Z(76)
        n_lines = col_n + (1 if more > 0 else 0)
        rows_end = rows_top + int(n_lines * ROW_H * z)
        H = max(Z(120), rows_end + Z(16))

        self._W, self._H = W, H
        geom = f"{W}x{H}"
        if geom != self._last_geom:
            self._last_geom = geom
            x, y = self.root.winfo_x(), self.root.winfo_y()
            self.root.geometry(f"{geom}+{x}+{y}")

        c.delete("all")

        # --- 切角窗体 ---
        s = Z(12)
        pts = [s, 2, W - 2 - s, 2, W - 2, 2 + s, W - 2, H - 2 - s,
               W - 2 - s, H - 2, s, H - 2, 2, H - 2 - s, 2, 2 + s]
        c.create_polygon(pts, fill=BG, outline=EDGE, width=max(1, Z(2)))

        # --- 四角 HUD 括线 (W/H 已含缩放, 边距只缩放一次) ---
        m, arm = Z(10), Z(15)
        for x0, y0, dx, dy in ((m, m, 1, 1), (W - m, m, -1, 1),
                               (m, H - m, 1, -1), (W - m, H - m, -1, -1)):
            c.create_line(x0, y0, x0 + arm * dx, y0,
                          fill=CYAN, width=max(1, Z(2)))
            c.create_line(x0, y0, x0, y0 + arm * dy,
                          fill=CYAN, width=max(1, Z(2)))

        # --- 标题(青色辉光) ---
        title = "J.A.R.V.I.S"
        for ox, oy, col in ((1, 1, CYAN_G), (0, 0, CYAN)):
            c.create_text(Z(26 + ox), Z(22 + oy), text=title, anchor="w",
                          font=self.f_title, fill=col)
        tw = self.f_title.measure(title)
        c.create_text(Z(26) + tw + Z(12), Z(23), text="路由设备监控", anchor="w",
                      font=self.f_cn, fill=DIM)

        # --- 右上: 透明度(调整后显示 3s, 渐隐) + 关闭 ---
        a_pct = self._pct_alpha()
        c.create_text(W - Z(58), Z(22), text=f"{int(self.opacity * 100)}%",
                      anchor="e", font=self.f_sub, fill=_mix(BG, DIM, a_pct),
                      tags="pct", state="normal" if a_pct > 0 else "hidden")
        c.create_text(W - Z(26), Z(21), text="✕", anchor="c",
                      font=self.f_x, fill=AMBER)

        # --- 状态行 ---
        n_online = sum(1 for r in self.rows if not r.get("ghost"))
        n_away = len(self.rows) - n_online
        dot_col = CYAN if self._dot else CYAN_D
        c.create_oval(Z(26), Z(38), Z(33), Z(45), fill=dot_col, outline="")
        away_txt = f"  ·  {n_away} AWAY" if n_away else ""
        c.create_text(Z(40), Z(41),
                      text=f"ARP·SWEEP  |  {n_online} ONLINE{away_txt}  |  {self.ts}",
                      anchor="w", font=self.f_sub, fill=DIM)

        # --- 分隔线 ---
        c.create_line(Z(24), Z(60), W - Z(24), Z(60), fill=GRID,
                      dash=(4, 4), width=1)

        # --- 双列分隔线 ---
        if two:
            c.create_line(col_w, rows_top - Z(4), col_w,
                          rows_top + int(col_n * ROW_H * z),
                          fill=GRID, dash=(3, 5), width=1)

        # --- 设备行 (列优先填充: 左列放完再放右列) ---
        now = time.time()
        row_h = int(ROW_H * z)
        for i, r in enumerate(show):
            x0 = 0 if i < col_n else col_w
            y = rows_top + (i if i < col_n else i - col_n) * row_h
            is_self = r["self"]
            is_ghost = r.get("ghost")
            flashed = (not is_ghost) and now - self.flash.get(r["ip"], 0) < 3.0
            led = AMBER if (is_self or flashed) else (CYAN_D if is_ghost else CYAN)
            if is_self:
                rgt = (x0 + col_w - Z(20)) if two else (W - Z(20))
                c.create_rectangle(x0 + Z(20), y - Z(11), rgt, y + Z(11),
                                   fill=ROW_TINT, outline="")
            c.create_oval(x0 + Z(28), y - Z(3), x0 + Z(35), y + Z(4),
                          fill=led, outline="")
            nm = r["name"][:18]
            c.create_text(x0 + Z(44), y, text=nm, anchor="w", font=self.f_row,
                          fill=AMBER if is_self else (DIM if is_ghost else TEXT))
            bw = self.f_row.measure(nm) if (is_self or is_ghost) else 0
            if is_self:
                c.create_text(x0 + Z(44) + bw + Z(8), y, text="本机", anchor="w",
                              font=self.f_cn_s, fill=AMBER)
            elif is_ghost:
                c.create_text(x0 + Z(44) + bw + Z(8), y, text="暂离", anchor="w",
                              font=self.f_cn_s, fill=DIM)
            c.create_text(x0 + ip_x, y, text=r["ip"], anchor="w",
                          font=self.f_ip, fill=CYAN_D if is_ghost else DIM)

        if more > 0:
            y = rows_top + int(col_n * ROW_H * z)
            c.create_text(Z(44), y, text=f"+{more} 台 …", anchor="w",
                          font=self.f_cn, fill=DIM)


# ================= 系统托盘 =================
def run_tray(win: App, on_quit):
    import pystray
    from PIL import Image, ImageDraw

    def icon_img():
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.ellipse([2, 2, 62, 62], fill=(6, 10, 17, 255))
        d.ellipse([8, 8, 56, 56], outline=(46, 230, 255, 255), width=5)
        d.ellipse([24, 24, 40, 40], fill=(46, 230, 255, 255))
        return img

    menu = pystray.Menu(
        pystray.MenuItem("显示 / 隐藏", lambda: win.toggle(), default=True),
        pystray.MenuItem("透明度", pystray.Menu(
            pystray.MenuItem("+5%", lambda: win.set_opacity_async(win.opacity + 0.05)),
            pystray.MenuItem("-5%", lambda: win.set_opacity_async(win.opacity - 0.05)),
            pystray.MenuItem("70%", lambda: win.set_opacity_async(0.70)),
            pystray.MenuItem("85%", lambda: win.set_opacity_async(0.85)),
            pystray.MenuItem("100%", lambda: win.set_opacity_async(1.0)),
        )),
        pystray.MenuItem("退出", lambda: on_quit()),
    )
    icon = pystray.Icon("router_monitor", icon_img(), "JARVIS 路由监控", menu)
    threading.Thread(target=icon.run, daemon=True).start()
    return icon


def main():
    out_q: Queue = Queue()
    root = tk.Tk()
    root.title("router-monitor")
    win = App(root, out_q)
    scanner = Scanner(out_q)
    scanner.start()

    state = {"icon": None, "quit": False}

    def do_quit():
        if state["quit"]:
            return
        state["quit"] = True
        scanner.stop = True
        win.save_cfg()
        icon = state["icon"]
        if icon:
            try:
                icon.visible = False       # 先摘掉托盘图标, 防残留
            except Exception:
                pass
        root.destroy()
        if icon:
            try:
                icon.stop()                # 停托盘消息循环(含清理)
            except Exception:
                pass

    def quit_app():
        # 可能来自托盘线程: Tk 调用一律回主线程执行
        # (跨线程直接 root.destroy 会中途抛错被吞 -> 点退出没反应、进程残留)
        try:
            root.after(0, do_quit)
        except Exception:
            pass

    win.on_quit = quit_app
    root.protocol("WM_DELETE_WINDOW", win.hide)   # ✕ -> 托盘
    state["icon"] = run_tray(win, quit_app)
    root.mainloop()


if __name__ == "__main__":
    main()
