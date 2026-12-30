# HOOK 修改说明

这份文档讲的是 `hook/` 里那个 DLL 是怎么工作的、为什么要改它、以及游戏更新后怎么重新校准。

原项目（[logosama/Sky_NFC_for_PC](https://github.com/logosama/Sky_NFC_for_PC)）的 hook 是按
**Steam 版 0.35.2 / build 426499** 校准的。而国内玩家装的多是**网易 FeverGames 版**，
构建号完全不同，函数位置、栈帧大小、调用约定都有差异，直接拿来用必然是
`fn=0x0`（找不到函数）。所以这里做了两件事：

1. 把锚点从「绝对地址」改成「模块基址 + RVA」，抗 ASLR；
2. 在国服客户端上重新定位三个锚点，并按它的调用约定重写注入调用。

---

## 1. 这个 hook 到底在干什么

一句话：**让游戏自己去处理一条徽章链接**。

```
徽章数据（NFC 标签 / 存下来的链接）
        │
        ▼
   一条 URL：https://sky.thatg.co/?s=xxx&c=xxxxxxxxx
        │
        ▼
   hook 在游戏主线程上调用 Game::OnOpenedWithURL(this, url, fromNFC=1)
        │
        ▼
   游戏解析 URL → 分类 → 走 STAR/标签校验分支 → 发请求给服务器
```

所以 hook 不需要伪造协议、不需要改包，只要在正确的线程上、用正确的参数调一次函数就行。
麻烦的地方全在「找到那个函数」和「参数怎么传」上。

---

## 2. 三个锚点

| 名字 | 用途 | 国服 **434100 (0.17.1)** | 国服 432080 (0.16.9) | 国服 421730 (0.16.8) | Steam 0.35.2 |
|---|---|---|---|---|---|
| `FIXED_ONOPENURL` | `Game::OnOpenedWithURL` 函数体 | RVA `0x1567590` | RVA `0x15355a0` | RVA `0x14d3a60` | VA `0x141172680` |
| `FIXED_VTABLE` | 该类虚表（含该函数项） | RVA `0x248bc80` 第 16 项 | RVA `0x2437900` 第 16 项 | RVA `0x23a8f20` 第 16 项 | VA `0x141f0ed80` |
| `FIXED_HOOK_TARGET` | 高频调用的 tick 源 | RVA `0x1dd5180` | RVA `0x1d856e0` | RVA `0x1d03d20` | VA `0x141925e80` |

当前校准的是 **434100 / 0.17.1**（2026-12-30 更新）。

- **ONOPENURL**：真正干活的函数。
- **VTABLE**：用来在进程内存里「扫」出活的 `Game` 实例——
  做法是把整片可读内存扫一遍，找首 8 字节等于 `base + vtable_rva` 的对象。
  找到的那个就是 `this`，不需要从别处拿。
- **HOOK_TARGET**：trampoline 的落点。注入不能在自己线程里做（游戏不在那个线程上，
  会崩），所以要在游戏高频调用的函数上装一个 14 字节的 far jump，借它的线程执行队列里的注入。

三个都写在 `hook/common.c` 顶部的 `FIXED_*` 宏里。

---

## 3. 为什么必须是 RVA，不能是绝对地址

原项目用的是绝对 VA（`0x141172680`），隐含假设「镜像加载在首选基址 `0x140000000`」。

实测这台机器上客户端每次启动的基址都不一样：

```
0x7ff7ae630000
0x7ff6d7f50000
0x7ff6b3630000
```

因为镜像被 ASLR 重定位了。拿着 `0x141172680` 去读，读到的是别人的代码。
所以现在所有锚点都存 RVA，运行时时 `base = GetModuleHandle("Sky.exe")` 再加起来：

```c
uint64_t fixed_openurl = mi.base + FIXED_ONOPENURL;
```

`hook/common.c` 里 `common_init()` 就是这么做的，日志里能看到：

```
module base=0x7ff64c340000 text=... rdata=...
resolve: onopenurl=0x7ff64d8a7590 hook_target=0x7ff64e115180
vtable=0x7ff64e7cbc80
```

三个值分别等于 `base + 0x1567590`、`base + 0x1dd5180`、`base + 0x248bc80`。

---

## 4. 为什么必须从内存 dump，不能直接反编译 exe

国服客户端的 `.text / .rdata / .data` 在**文件里**是这样的：

```
.text     va=0x00001000  vsize=0x0222c8c6  raw=0x00000000   ← 文件里没有
.rdata    va=0x022b8000  vsize=0x0165a2f0  raw=0x00000000   ← 文件里没有
```

`rawsize = 0`，真正的代码在 `.netease` 段里加密存放，运行时才由壳解密。
所以任何「静态扫描 exe 找特征码」的做法在这版上都会 0 命中
（项目自带的 `tools/verify_anchors.py` 就是干这个的，在国服客户端上必然全红）。

正确做法是从**运行中的进程**里把解密后的段读出来。hook 自己就提供了这个能力：

```
> dump            # 通过本地 IPC 发给已加载的 DLL
dump OK
```

它会把段写到 `%APPDATA%\sky-badge\dump\<section>_<rva>.bin`。
DLL 本来就在游戏进程里，这一步**不需要管理员权限**。

---

## 5. 怎么定位 `OnOpenedWithURL`

新版上原来的 49 字节字节签名全部失效。换用**语义锚点**：函数内部的日志字符串。

国服客户端里这些串都是明文，而且几乎每个只有 1 处代码引用：

```
Game::OnOpenedWithURL: 
Game::OnOpenedWithURL failed to parse 
Game::OnOpenedWithURL failed to identify 
Game::OnOpenedWithURL received LevelDeeplink...
fromNFC: 
```

`tools/re/find_anchor.py` 就是干这个的：在 `.text` 里找 RIP 相对引用的
`lea reg,[rip+disp]`，算出目标地址，看它是不是指向上述字符串之一，命中就反推函数头。

```bash
python tools/re/find_anchor.py "%APPDATA%\sky-badge\dump"
```

**注意一个坑**：脚本往回找 `int3` 填充来定函数头，有时会停在**前一个小函数**上。
判据是看序言：

```
55 48 83 EC 30 ...                       ← 小函数，不是它
55 41 57 41 56 41 55 41 54 56 57 53 B8 …  ← 目标：8 个 push + mov eax,帧大小
```

这个坑踩过两次。真正的函数栈帧非常大（421730 是 `0x17c78`，432080 和 434100 都是 `0x17cb8`），
所以序言里紧跟 `53` 的是 `B8 imm32`（`mov eax, frame_size`）然后 `E8` 调 `__chkstk`。

---

## 6. 调用约定与 `fromNFC`

反编译出来的实际签名只有三个参数：

```c
void Game::OnOpenedWithURL(Game *this, char *url, int fromNFC);
//  rcx = this   rdx = url   r8 = fromNFC
```

内部大致是：

```c
bool ok = UrlParser_Parse(url, &this->urlObj);      // this + 0x1280
log("OnOpenedWithURL: type= url= fromNFC= parseSuccess=", ...);
if (!ok) { log("failed to parse " + url); return; }

switch (UrlType(this->urlObj, fromNFC)) {           // 返回 1..10
case 2:                                              // ★ STAR / 标签校验
    if (!fromNFC) break;
    req = NewRequest(StarService(), ...);
    strncpy(req + 0x38, url, 0x200);
    Dispatch(req);
    break;
case 1:                                              // 关卡深链
    if (!fromNFC) HandleDeepLink(...);
    break;
case 5: ...
default: log("failed to identify " + url);
}
```

关键在 `UrlType()` 的行为**随 `fromNFC` 变化**：

| `fromNFC` | 找什么 | 取什么 | 徽章链接的结果 |
|---|---|---|---|
| `0` | 字面量 `"type="` | 后面那个字符 | 找不到 → `default`，什么都不做 |
| `1` | `"?"` | 问号后第一个字符 | `?s=...` → `'s'` → case 2 |

所以 **`fromNFC` 必须传 1**，否则永远静默失败。这也是最初「注入成功但游戏没反应」的原因。

`hook/common.c` 的 `do_inject()` 里就是：

```c
register uint64_t r1 __asm__("rcx") = th;      /* this */
register uint64_t r2 __asm__("rdx") = (uint64_t)url;
register uint64_t r3 __asm__("r8")  = 1;       /* fromNFC */
__asm__ volatile("call *%0" :: "r"(g_onopenurl_fn), "r"(r1), "r"(r2), "r"(r3)
                 : "r9", "r10", "r11", "memory");
```

> 历史备注：421730 那版曾经按 6 参数（带两个栈参数）调用，是因为一开始认错了函数（见下一节）。
> 真正对上了之后就是干净的三参数。

---

## 7. 踩过的坑：虚表第 15 项不是它

这是花时间最多的一个错误。

国服 421730 的虚表里，**第 15 项**（偏移 `+0x78`）指向 `0x14d36b0`，它的序言也是
「8 个 push + 大栈帧」，日志串里也有 `fromNFC` 字样，看起来完全像目标。

但它其实是**聊天/举报**处理函数。反编译后能看到：

```c
... error_chat_msg ...
... recording_message_illegal ...
```

后果：注入不崩，但游戏会真的往聊天频道发一条消息——当时看到的现象是
「游戏里出现了我注入的链接」。

**正确的那个是第 16 项**（偏移 `+0x80`，434100 上是 RVA `0x1567590`）。
判别方法：第 16 项里才有完整的

```
Game::OnOpenedWithURL: 
Game::OnOpenedWithURL failed to parse 
Game::OnOpenedWithURL failed to identify 
```

这套日志。定位函数之后，用「谁在虚表里引用它」反过来确认槽位：

```python
# .rdata 里搜指向该函数的 8 字节指针，往前回溯到虚表起点
ptr = struct.pack("<Q", base + fn_rva)
```

---

## 8. 踩过的坑：tick 源不是通用的

trampoline 需要一个「游戏线程上高频调用」的落点。Steam 版和 421730 用的是
「分析事件名 → 事件 ID」的映射函数（`FIXED_HOOK_TARGET`）。

但在 432080 上，登录后这个函数**根本不触发**：补丁确认在内存里（`FF 25` + trampoline 地址），
`ticks` 却恒为 0。因为登录界面没有事件流。

解决办法：`hookwnd` 命令——改挂游戏主窗口的 `WndProc`。

```c
HWND h = 最大的可见窗口;                       // EnumWindows + GetClientRect 面积最大
LONG_PTR wp = GetWindowLongPtrW(h, GWLP_WNDPROC);
// 只接受落在游戏模块地址范围内的 WndProc，DefWindowProc 之类不能碰
```

实测 2 秒 490+ 次，足够。代价是它只在**窗口收到消息**时才跑，
所以注入时游戏必须在前台、最好动一下鼠标。

`badge_inject.py` 里的 `hook_mode: "auto"` 会自动处理：
先试模块 tick，1 秒内 `ticks` 不动就 `unhook` 再 `hookwnd`。

> 相关修复：`hook_install()` 会覆盖 `g_hook_target`，所以 `hookwnd` 之后
> 再发 `hook` 会把补丁打到 WndProc 上。现在 `hook` 命令用独立的
> `g_resolved_target`，永远指向模块 tick 函数。

---

## 9. 游戏更新后：完整重锚流程

游戏大版本更新后，锚点会整体位移（421730 → 432080 位移了约 0x5 万字节；432080 → 434100 又移了约 0x3 万字节）。
表现为 `ping` 返回 `fn=0x0`，或者 `hook FAIL`。

### 步骤 1：拿到新代码段

启动游戏到登录界面，用工具点「诊断」（会加载 DLL 并触发 `dump`），
或者手动：

```bash
python -c "..."   # 或者直接对 IPC 端口发 dump 命令
```

dump 落在 `%APPDATA%\sky-badge\dump\`，文件名带 RVA，例如 `text_1000.bin`。

### 步骤 2：算新锚点

这一步要算三样东西，**来自两套方法**，不能只跑一个脚本就完事。

**2.1 `OnOpenedWithURL` 函数体**（靠函数里的日志串做 xref）

```bash
python tools/re/find_anchor.py "%APPDATA%\sky-badge\dump"
```

输出候选函数头和首字节。**看过序言**确认不是前一个小函数（见第 5 节）：
目标是 8 个 push + `B8 <frame>` + `E8` 调 `__chkstk`；看到 `55 48 83 EC 30`
这种小序言就继续往后找。

**2.2 tick 函数**（没有日志串，必须用单独的脚本）

`find_anchor.py` 的输出里**没有** tick 函数的任何信息。tick 函数是在
`.text` 里按「序言 + 第一个 `LEA` 指向 `"null"` 哨兵」扫出来的：

```bash
python tools/re/find_tick.py "%APPDATA%\sky-badge\dump"
```

判据：序言 `55 56 48 83 EC 28 48 8D 6C 24 20 48 89 CE 48 8D 15 <disp> E8 ...`，
且 `<disp>` 指向 `.rdata` 里的字符串 `"null"`。脚本会打印唯一命中的 RVA、
`LEA` 位移字节（要填进 `SIG_HOOK_ADDR`）和 `FIXED_HOOK_TARGET` 的取值。

> **把结果交给 AI 时，两个脚本的输出都要贴**。只贴 `find_anchor.py` 的
> 「候选函数头 + 首字节」，AI 是推不出 tick 的——那段输出里根本没有 tick 的信息。

**2.3 虚表**

虚表用「指向该函数的指针在 `.rdata` 里的位置」反推，槽位一般仍是第 16 项。
也可以让旧 DLL 的 `ping` 给出 `vt`（它内部会 `find_vtable`），
再用 `vt - base` 得到 RVA。

### 步骤 3：改 `hook/common.c` 五处

| 位置 | 改什么 |
|---|---|
| `FIXED_ONOPENURL` | 新函数 RVA |
| `FIXED_HOOK_TARGET` | 新 tick 函数 RVA |
| `FIXED_VTABLE` | 新虚表 RVA |
| `MAGIC_ONOPENURL` | 新函数前 24 字节（含帧大小、`__chkstk` 位移） |
| `SIG_ONOPENURL` | 同上，但 `__chkstk` 的 rel32 用 `0xFF` 通配 |

`SIG_HOOK_ADDR` 里的 LEA 位移也要跟着改，那是用来区分同序言兄弟函数的。

> `MAGIC_*` 是「固定地址优先」的快速校验；校验失败会自动回退到 `SIG_*` 全段扫描，
> 所以就算 MAGIC 忘了改也能跑，只是每次启动多花一两秒、日志里会多一行 mismatch。

### 步骤 4：编译

Windows（MSYS2 / mingw-w64）：

```bat
x86_64-w64-mingw32-gcc -shared -s -O2 -o sky_hook.dll hook\common.c hook\windows.c -lws2_32
```

Linux：

```bash
gcc -shared -fPIC -O2 -o sky_hook.so hook/common.c hook/linux.c -lpthread
```

`-s` 会去掉符号表（55 KB → 24 KB），发布版建议带上。

### 步骤 5：不用重启游戏，热加载

```bash
python tools/re/hotload.py "C:\tmp\hookbuild\sky_hook_new.dll"
```

原理是 IPC 的 `load` 命令，DLL 内部用 `LoadLibraryW` 加载新文件
（宽字符接口，中文路径才不会报 error 126），新实例解析好锚点后接管端口文件。
**每次要用新文件名**，同名模块不会重复加载（会返回 `already loaded`）。

### 步骤 6：验证

```
ping     → pong main=1 hook=0 fn=0x7ff6b4b655a0 vt=0x7ff6b5a67900 ticks=0
find     → found this=0x1d9ccb60300
hookwnd  → hook OK
ping     → ticks 递增
inject   → 日志里出现 INJECT done，游戏里徽章生效
```

---

## 10. 代码结构导览

`hook/common.c`（平台无关核心）：

| 函数 | 作用 |
|---|---|
| `common_init()` | 解析锚点、找虚表、起 IPC 服务 |
| `pattern_scan()` | 全段扫描，`0xFF` 为通配符 |
| `find_vtable()` | 扫 `.rdata` 找指向函数的指针并回溯虚表起点 |
| `hook_install()` / `hook_uninstall()` | 装/卸 14 字节 far jump + trampoline |
| `do_inject()` | 在游戏线程执行，调用 `OnOpenedWithURL` |
| `ipc_handle()` | 文本行协议，见下表 |
| `dump_sections()` | 把解密后的段写到 `%APPDATA%` |

IPC 命令（本地回环，`%APPDATA%\sky-badge\ipc_port` 里是端口号）：

| 命令 | 说明 |
|---|---|
| `ping` | `pong main= hook= fn= vt= ticks=` |
| `hook` | 在模块 tick 函数上装 trampoline |
| `hookwnd` | 改在窗口 WndProc 上装（备用 tick 源） |
| `unhook` | 卸载并还原原始字节 |
| `inject <url>` | 排队一条链接，等 trampoline 执行 |
| `find` | 只扫实例，不调用（安全的探活） |
| `dump` | 导出解密后的段 |
| `load <dll>` | 热加载另一个 hook 构建 |

`hook/windows.c` / `hook/linux.c` 只提供 `plat_*` 平台层：
读写内存、改页属性、取模块信息、扫实例、找 WndProc、打日志。

---

## 11. 还原与留痕

- `unhook` 会把目标函数首字节原样写回（`g_orig_bytes`），日志打 `HOOK removed`。
- 想确认真的还原了，用 `tools/re/chkpatch.py` 逐字节读回来比对。
- 关掉游戏进程后，注入的模块和所有补丁一起消失，不留持久改动。

## 12. 局限与风险

- 只对校准过的那一版客户端负责。客户端每次大更新都要重来一遍第 9 节。
- 网易客户端带加固和反外挂组件，注入 DLL 属于修改游戏进程，**存在被检测的风险**。
  这是使用者自己的判断，代码本身不做任何对抗检测的事。
- `dump` / `load` / `find` 这些诊断命令是给移植校准用的，发布版是否保留自己决定。
- 这个 hook 只调用游戏自己的函数，不修改游戏逻辑、不伪造网络包。徽章是否生效
  仍由服务器判定（当天已领过、链接失效都会表现成「没反应」）。
