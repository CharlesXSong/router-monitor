# router-monitor 设计与开发文档

> 面向维护与二次开发。README 里已有的使用说明不在此重复，这里只讲"为什么这么设计"和"踩过什么坑"。

## 1. 目标与设计约束

**目标**：一个常驻桌面浮窗，实时显示局域网已连接设备（名字 + IP），免维护。

**关键约束（决定了全部技术选型）**：

1. **免认证**：不登录路由器、不抓 token。小米 LuCI 的 stok 会过期，SSH 要刷机，都违背"免维护"。
2. **只看设备名 + IP**：不需要信号、速率、流量——这把数据源直接限定在 ARP 层。
3. **双击即用、无控制台**：单 `.py` 文件，不装 Python 包、不出 cmd 窗口。
4. **UI 风格固定**：JARVIS HUD 风格为最终版式，后续迭代不得改动框架。

由此推导的技术栈：**Python 3.12 + tkinter（自绘 Canvas）+ pystray + ctypes(Win32)**。
Python 在此场景是务实最优（迭代快、Win32 ctypes 直调、与用户既有 PEP 723+uv 工具链一致）；
性能瓶颈不成立（1Hz 级扫描 + 每秒几帧重绘，纯 IO 型负载）。

## 2. 总体架构

```
                ┌─────────────────────────────────────────────┐
                │                Scanner 线程                  │
                │  scan_subnet(): SendARP 并发扫 /24 → arp -a  │
                │  build_rows(): 在线行 + 幽灵行(90s) + 排序    │
                └──────────────┬───────────────┬──────────────┘
                        Queue  │               │ request_names()
                               ▼               ▼
                ┌──────────────┐      ┌────────────────────┐
                │  Tk 主线程    │      │ _nsl_exec 线程池(16) │
                │  App._tick   │      │ gethostbyaddr 反查   │
                │  400ms 取数  │      │ fire-and-forget 回调  │
                │  App._anim   │      │ → _name_cache        │
                │  700ms 脉冲  │      └────────────────────┘
                └──────┬───────┘
                       │ Canvas 全量重绘 / itemconfigure
                       ▼
                ┌──────────────┐      ┌────────────────────┐
                │ JARVIS 浮窗   │◀────▶│ pystray 托盘线程     │
                │ (透明色键窗)  │ after │ (菜单回调→主线程)    │
                └──────────────┘ (0,) └────────────────────┘
```

**线程模型要点**：

| 线程 | 职责 | 禁忌 |
|---|---|---|
| Tk 主线程 | 全部 UI、config 读写 | 不做任何阻塞 IO |
| Scanner 线程 | SendARP/arp -a/组装行 | 不碰 Tk |
| _nsl_exec 池 | 主机名反查 | 结果只写缓存 |
| pystray 线程 | 托盘消息循环 | **回调里禁止直接调 Tk**，一律 `root.after(0, ...)` |

> ⚠️ 最后一条是血的教训：托盘"退出"曾直接 `root.destroy()`，跨线程调 Tk 中途抛错被吞，
> 表现为"点了没反应 + 进程残留"。所有托盘回调必须 marshal 回主线程（`toggle` /
> `set_opacity_async` / `quit_app` 三个入口都是这个模式）。

## 3. 数据通路详解

### 3.1 免认证探测：SendARP + arp -a

1. `scan_subnet()` 用持久线程池（128 workers）对 /24 全段并发 `SendARP`（iphlpapi）。
2. `cf_wait(futs, timeout=4)` 后解析 `arp -a` 输出得到 `{ip: mac}`（正则匹配 IP+MAC 行，
   过滤广播 ff-ff、组播 01:00:5e、224./239./255. 段）。
3. **迟到应答合并**：若有探测未完成（省电设备应答慢），多等 0.6s 再读一次表并合并，
   避免唤醒慢的设备刚好错过读表窗口。

**为什么不用 GetIpNetTable（ctypes）**：曾按文档手写 `MIB_IPNETROW` 结构体解析，
实测 `dwAddr` 落在行内偏移与 MSDN 布局对不上（301 条 API 数据解析出 0 条），
dump 缓冲区逐字节验证后放弃，改解析 `arp -a` 文本——简单、稳、够用。
（经验：Win32 表结构 ctypes 布局不符时，与其猜 padding 不如换官方命令行输出。）

**为什么 SendARP 而不是 ping**：ARP 是二层协议，设备省电时 ICMP 可能被忽略但 ARP 表已缓存；
且 SendARP 由系统处理超时，无 root/raw socket 依赖。

### 3.2 主机名反查：fire-and-forget

- `request_names()` 把未知名字的 IP 提交到 16 线程池，**立即返回**。
- `_nsl_done` 回调写 `_name_cache`；失败记空串 + 45s 冷却（`NAME_RETRY_SEC`）后重试。
- UI 取名走 `cached_names()`，查不到显示 `设备-xxxx`（MAC 后 5 位）。

**为什么不用 `with ThreadPoolExecutor` 阻塞等结果**：这是 v1 界面"几分钟不刷新"的根因。
`gethostbyaddr` 对无 PTR 的设备（手机随机 MAC）在 Windows 上挂 5~30s，`with` 块退出时
`shutdown(wait=True)` 等全部线程结束，扫描循环整个卡死。教训：**任何在 UI 数据通路上的
异步任务，收集结果必须 fire-and-forget + 回调，绝不 join**。

### 3.3 幽灵机制（ghost）

手机省电休眠时不回 ARP，条目过期就"消失"；路由器页面显示的是关联状态（睡着也在线），
两者口径不同。为消除闪烁式忽隐忽现：

- `Scanner.seen: {ip: {mac, last, first, self}}` 记忆所有见过的设备（`first` 为上线/回归时刻，
  断档 >10s 再出现视为回归，重新计"新设备"时钟）。
- 行组装时：在线 = 正常行；消失未满 `GHOST_SEC=90` = `ghost=True` 行（暗显 + "暂离"徽标）；
  超龄从 `seen` 清除。
- 排序：本机 > 新上线/回归（`NEW_SEC=30` 内）> 在线（近上线在前，IP 兜底）> 幽灵垫底
  （近者在前）。截断 `MAX_ROWS=20` 时先藏幽灵行，在线设备永远露着。
- 状态行显示 `N ONLINE · M AWAY`。

`build_rows()` 抽成独立方法，可用假 `arp` 表单测（幽灵保留/超龄清理/本机置顶均有用例）。

### 3.4 网关排除与本机置顶

- `detect_gateway()`：解析 `route print -4` 的 0.0.0.0 默认路由第三列 → 路由器自身，
  从展示列表排除（网关不算"已连接设备"）。
- 本机 IP（`local_ip()` 向网关方向 UDP connect，让路由选中局域网网卡）永远置顶、
  琥珀 LED + "本机"徽标；同机其他网卡 IP（双网卡/虚拟网卡）不重复展示。
- **代理/VPN 健壮性**：网段与本机 IP 一律以**默认网关**为锚点推导，不用"探出口 IP"
  （代理 TUN 下出口是虚拟网卡 172.19.x 之类，会把网段带偏→什么都扫不到）。
  `detect_gateway()` 结果缓存（`local_ip` 每轮调用）；网关探测失败才退回 UDP 探出口。

## 4. UI 与交互机制

### 4.1 JARVIS 视觉（Canvas 自绘）

- **切角窗体**：`-transparentcolor KEY`（`#010203` 色键）+ 8 点 polygon 真镂空，非贴图圆角。
- **四角 HUD 括线**：坐标必须"只缩放一次"——`m, arm = Z(10), Z(15)`，角点用 `W - m`
  （W 已含缩放）。**坑**：曾写成 `Z(W - 10)` 双重缩放，z=0.7 时括线画进窗内中部、
  z=2.0 时画出窗外消失。规律：**已缩放的坐标不要再乘 z**。
- **脉冲点/闪烁**：`_anim` 700ms 翻转 LED；新设备琥珀闪烁 3s。
- **多设备双列布局**：`len(show) >= TWO_COL_MIN(7)` 自动切双列（列优先填充，高优先级在左列，
  中间虚线分隔），20 台只占原 10 行的高度，窗口不随设备数拉长；单列 ≤6 台保持原紧凑版式。
- **重绘纪律**（v3.1 修掉界面闪跳后确立）：
  1. 字体 `configure` 仅在 zoom 变化时调用（每帧调 7 次会触发全窗重绘抖动）；
  2. `_tick` 仅数据变化时重绘；
  3. 光标切换带缓存，`<Motion>` 里无变化不 `config`。

### 4.2 透明度与滚轮手势

`set_opacity()` 同步调 `root.attributes("-alpha")`（实测 0ms）并 `itemconfigure("pct")`
即时刷新读数（O(0.1ms)，不触发全量重绘——曾只在 700ms 动画周期刷读数，
平均等 350ms，被感知为"滚轮 300ms 才响应"）。

**滚轮手势**（消除高精度滚轮的感知延迟）：

```
step = 0.08 * delta/120           # 一格 ±120 → 8%
若距上次滚轮 > 250ms（新手势）:
    step = sign(delta) * max(|step|, 0.04)   # 首事件保底 4% 立即可见
```

高精度滚轮把"一格"拆成一串小 delta 事件，纯按比例会每事件只变 ~1% 肉眼不可见，
要攒 300ms 才"开始变"；保底步进让每个手势第一瞬间就有可见反馈，后续平滑累计。
透明度/缩放/位置写 `config.json`（`_save_later` 600ms 防抖）。

**读数显隐**：右上 `%` 默认隐藏，仅调整后亮起 `PCT_HOLD=3s`，再经 `PCT_FADE=0.8s`
颜色插值渐隐（DIM→BG）。渐变靠 `_pct_tick` 50ms 级 `itemconfigure`（只改颜色/显隐，
不触发全量重绘）；每次调整重置计时。状态行时间只显示 `HH:MM`——扫描约 5s 一轮，
秒级显示在该节奏下像"卡表"，分钟级作为"数据截止时刻"锚点刚好。

### 4.3 缩放与命中区

- zoom 0.70~2.00，拖角时锚定对角，按鼠标到锚点距离比例缩放（`_move` 里先 `_draw`
  再用新 `_W/_H` 回正锚点）。
- 命中区：`_hit_close`（右上 42z×38z）、`_hit_resize`（四角 16z）；`_hover` 按命中
  切换 hand2 / size_nw_se / size_ne_sw 光标。

### 4.4 无控制台启动链

```
双击 main.py
  └─ python.exe（文件关联，带 cmd 窗口）
       └─ _bootstrap()：检测 sys.executable 是 python.exe
            └─ Popen pythonw.exe main.py → 自己退出（cmd 一闪即逝）
                 └─ import 检查 pystray/PIL
                      └─ 缺 → uv run --python sys.executable main.py（PEP 723 装依赖后重跑）
                           └─ main()：Tk + Scanner + 托盘
```

**两个坑**：

1. `uv run` 默认建的 venv 解释器不带 tkinter（`ModuleNotFoundError`）——必须
   `--python sys.executable` 基于当前解释器建 venv。
2. 自举逻辑必须放在 `if __name__ == "__main__"` 守卫内，否则测试代码 `import main`
   也会触发重开实例。

**子进程一律 `creationflags=CREATE_NO_WINDOW`**：pythonw 无控制台，`arp`/`route`
是控制台程序，不加此标志每次调用 Windows 都新开一个控制台窗口再销毁
（每几秒闪一个 cmd，还抢置顶导致浮窗闪跳）。曾把这现象误判成 UI 重绘问题，
8.5s 控制台窗口数采样定位到真因。

## 5. 性能实测与响应性

| 路径 | 实测 | 结论 |
|---|---|---|
| `root.attributes("-alpha")` | 0ms | 透明度不是延迟源 |
| wheel handler 总耗时 | 0.06ms | 事件处理不是延迟源 |
| 事件入队→handler 执行 | 0.2ms | Tk 队列不堵 |
| `_draw` 全量重绘 | avg 17ms / max 89ms | 可接受，但勿在高频路径调 |
| 一轮扫描 | ~4s（254 并发 SendARP + 4s wait） | 周期 ~5s |
| 名字反查 | 零阻塞（fire-and-forget） | 名字 1~2 轮内到货 |

感知延迟（"滚轮 300ms 才变"）排查经验：**先量化代码路径再猜**——本次实测直接排除了
代码路径后，才锁定到"读数刷新周期 + 高精度滚轮小 delta"两个感知层问题。
下一步若还有延迟疑点，应挂 WM_MOUSEWHEEL 钩子测消息到达时间。

## 6. 演进历史

| 版本 | 内容 | 关键教训 |
|---|---|---|
| v1 | SendARP + arp -a + tkinter 浮窗 + 托盘 | GetIpNetTable ctypes 布局与文档不符 → 改解析 arp -a |
| v1.1 | PEP 723 + uv 自举、删 bat、网关排除 | uv venv 无 tkinter → `--python sys.executable` |
| v2 | JARVIS UI、本机置顶、修慢刷新、透明度 | 反查 `with ThreadPoolExecutor` 阻塞拖死扫描 → fire-and-forget |
| v3 | 滑条移出、IP 左对齐、手型光标、四角缩放、pythonw 自启 | 自举须 `__name__` 守卫；Canvas 假滑条不跟手（每 move 全量重绘） |
| v3.1 | 修控制台闪现 + 界面闪跳 | pythonw 无控制台 → 子进程闪窗，`CREATE_NO_WINDOW`；font.configure 每帧触发重绘 |
| v3.2 | 滚轮步进、括线双重缩放、幽灵机制 + 迟到应答合并 | 已缩放坐标不要再乘 z；协议层口径差异（关联态 vs ARP 应答） |
| v3.3 | 滚轮手势保底 + 读数即时刷新；托盘退出 marshal | 跨线程调 Tk 必炸且异常被吞；感知问题要实测定位 |

## 7. 已知限制与扩展方向

**限制**：

- 路由器侧自定义设备名拿不到（免认证的代价）；IoT 设备多显示 `设备-xxxx`。
- ARP 口径 ≠ 路由器"在线"口径：休眠设备进"暂离"，90s 后移除。
- 仅 Windows（SendARP / arp -a / pythonw / 色键透明）。

**若要扩展，优先级建议**：

1. **可选 stok 源**：填入路由器 URL 后切换到 LuCI devicelist 接口拿路由器侧设备名，
   过期时浮窗变红提示换 URL——与 ARP 源可并存（名字合并）。
2. **上下线通知**：`Scanner.seen` 已有到达/离开时间，加 pystray 弹通知即可。
3. **单实例锁**：CreateMutexW 防双击多开（当前靠 pythonw 单实例手动管理）。
4. 便携化分发（若有送人需求）：考虑 C# WinForms 重写为单 exe——仅当"装完就忘的产品"
   成为需求时才值得，日常自用 Python 路径的迭代效率优势更大。
