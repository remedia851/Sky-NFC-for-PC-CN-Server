# tools/re —— 移植校准脚本

游戏更新后锚点会漂，这一组脚本用来重新定位。原理说明见
[`docs/HOOK修改说明.md`](../../docs/HOOK修改说明.md) 第 9 节。

## 需要的东西

- 游戏启动到登录界面（加固壳只在运行时解密代码）
- 一个已 dump 出来的代码段目录（`%APPDATA%\sky-badge\dump\`，
  文件名形如 `text_1000.bin`、`rdata_22b8000.bin`，末尾是 RVA）

dump 怎么来：hook 加载进游戏后，通过 IPC 发 `dump` 命令即可，
工具界面上点「诊断」就会触发。**不需要管理员权限**——DLL 本来就在游戏进程里。
（这也是为什么不再需要 `ReadProcessMemory` 版本的 dump 脚本：那条路要提权，
在 UAC 弹不出来或被拒的机器上根本走不通。）

## 三个脚本

### `find_anchor.py` —— 找 `OnOpenedWithURL`

```bash
python tools/re/find_anchor.py "%APPDATA%\sky-badge\dump"
```

按函数内部的日志串（`Game::OnOpenedWithURL: `、`failed to identify ` 等）
做 xref，输出候选函数头和首字节。工作在纯 RVA 空间，不需要模块基址。

**看序言再动手**：目标是 `55 41 57 41 56 41 55 41 54 56 57 53 B8 ...`
（8 个 push + `mov eax,帧大小`）。如果看到 `55 48 83 EC 30` 这种，
说明停在了前一个小函数上，继续往后找。

### `hotload.py` —— 热加载新编的 DLL

```bash
python tools/re/hotload.py "C:\tmp\hookbuild\sky_hook_432080_r2.dll"
```

不用重启游戏。DLL 内部的 `load` 命令用 `LoadLibraryW` 加载新文件，
新实例解析好锚点后接管 `ipc_port`。**每次要用新文件名**，同名会返回 `already loaded`。

### `chkpatch.py` —— 核对是否已还原

```bash
python tools/re/chkpatch.py                  # 检查默认的两个 RVA
python tools/re/chkpatch.py --rva 0x15355a0  # 只查一个
```

读目标函数首字节，有 `FF 25` 就是 trampoline 还在；`unhook` 后应该回到原始序言。
需要管理员权限（游戏是提权运行的）。

## 没包含的脚本

- **Ghidra 反编译**：要先把 dump 出来的段拼回一个可分析的 PE（还要修 ASLR
  重定位），再用 `analyzeHeadless` 打开。只有需要读懂分派逻辑时才用得上——
  单纯重锚只要 `find_anchor.py`。`tools/ghidra/` 里是上游留下的两个脚本，
  PE 重建环节需自己补。
- **离线签名核对**（`verify_anchors.py`）：国服客户端的段在文件里
  `rawsize = 0`，静态扫描必然 0 命中，只能对着 dump 做。
