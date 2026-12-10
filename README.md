# 光遇徽章助手（Sky Badge Assistant for PC）

一个用来在 PC 版《光·遇》里**通过链接调 用徽章**的小工具。

不需要 NFC 读写器，不需要手机：

1. 把徽章链接存进列表（名字 + 链接）
2. 点一下按钮
3. 程序把链接交给游戏自己的 `Game::OnOpenedWithURL` 处理，游戏照常走服务器校验

图形界面，单个 exe，自带管理员清单。

> 本项目完全免费。通过任何付费途径获得本程序的，都说明你被骗了。

> **本项目基于 [logosama/Sky_NFC_for_PC](https://github.com/logosama/Sky_NFC_for_PC)
> （commit `695023c`）修改而来，不是原创作品。** 修改内容与文件清单见
> [MODIFICATIONS.md](MODIFICATIONS.md)，许可与上游归属见 [NOTICE.md](NOTICE.md)。

---

## 目录

```
├── gui.py                图形界面（tkinter，打包成 exe）
├── badge_inject.py       注入逻辑：装 hook、排队、等 INJECT done
├── links.py              徽章链接库：解析 / 去重 / 查找 / 校验
├── runtime.py            运行时路径（兼容 PyInstaller onefile）
├── inject_dll.py         Windows DLL 注入器
├── hook/
│   ├── common.c          核心：锚点解析、pattern scan、trampoline、IPC
│   ├── common.h          共享声明 + 平台层接口
│   ├── windows.c         Windows 平台层（ReadProcessMemory / 扫实例 / WndProc）
│   └── linux.c           Linux 平台层（LD_PRELOAD，上游遗留，未在本机验证）
├── nfc/                  上游的 NFC 后端（libnfc / PC-SC / 手机中转），本项目未使用
├── tools/
│   ├── verify_anchors.py 离线核对锚点（只对未加壳的 exe 有效）
│   ├── re/               移植校准脚本：find_anchor / hotload
│   └── ghidra/           Ghidra 无头脚本
├── docs/
│   ├── HOOK修改说明.md   ★ 锚点原理、调用约定、重锚流程、踩坑记录
│   ├── game-updates.md   （上游）游戏更新应对手册
│   └── ...
├── config.json           配置
├── badges.txt            徽章列表（默认空）
├── DISCLAIMER.md         ★ 免责声明（使用前请读）
├── MODIFICATIONS.md      ★ 基于上游项目的修改声明
├── NOTICE.md             许可与上游归属说明
└── build.sh / build.bat  构建脚本
```

---

## 工作原理（三句话）

```
徽章链接 → hook 在游戏主线程调用 Game::OnOpenedWithURL(this, url, fromNFC=1)
        → 游戏按 URL 分类 → 走 STAR/标签校验分支 → 服务器发徽章
```

细节、锚点数值、以及「为什么必须传 `fromNFC=1`」全在
**[docs/HOOK修改说明.md](docs/HOOK修改说明.md)**。

---

## 构建

### 1. 注入模块（DLL）

需要 mingw-w64（MSYS2 的 `ucrt64` 或 `mingw64` 都行）：

```bat
x86_64-w64-mingw32-gcc -shared -s -O2 -o sky_hook.dll hook\common.c hook\windows.c -lws2_32
```

Linux（仅平台层，未验证）：

```bash
gcc -shared -fPIC -O2 -o sky_hook.so hook/common.c hook/linux.c -lpthread
```

### 2. 图形界面（exe）

需要**带 tkinter** 的 Python 3.9+：

```bat
pip install pyinstaller
pyinstaller --noconfirm --clean --onefile --windowed --uac-admin ^
  --name SkyBadge --hidden-import inject_dll --distpath dist --workpath build gui.py
```

产物 `dist\SkyBadge.exe`，和 `sky_hook.dll`、`badges.txt`、`config.json` 放同一目录。

### 3. 命令行版（可选）

```bash
python badge_inject.py --links            # 编号菜单，可多选 / 区间 / 按名字
python badge_inject.py --links --list     # 只列列表
python badge_inject.py --links --dry-run --index 1
```

---

## 使用

1. 启动游戏，登录进遇境。
2. 运行程序（需要管理员权限，程序自带 UAC 清单）。
3. 填名字 + 链接 → 添加 → 点按钮。首次点击会自动装 hook。
4. 点完把游戏切到前台动一下鼠标——注入靠窗口消息触发。

`badges.txt` 里一行名字一行链接即可，也支持 `名字 | 链接`。

---

## 适配的客户端

目前校准的是**网易 FeverGames 版 build 432080 / 0.16.9**。
Steam 版（0.35.2 / build 426499）需要另外改锚点，数值见
`docs/HOOK修改说明.md` 第 2 节的对照表。

客户端每次大更新都会让锚点位移，重锚流程见同文档第 9 节，
大致是：诊断 dump → `find_anchor.py` → 改 5 处常量 → 重编译 → 热加载。

---

## 免责声明

> 完整的免责声明见 **[DISCLAIMER.md](DISCLAIMER.md)**。使用本程序即视为已阅读并同意其全部内容。
> 下面是最要紧的四条：

- **完全免费**。通过任何付费途径获得本程序的，都说明你被骗了。
- **与官方无关**。未获 thatgamecompany / 网易授权，非官方第三方工具。
- **风险自担**。程序通过往游戏进程中加载模块来触发徽章，属于修改游戏进程；
  客户端带加固与反外挂组件，**存在被检测、被处罚的风险**，请自行判断是否在
  正式账号上使用（建议先用小号验证）。
- **按现状提供**。不附带任何担保，作者不承担账号封禁、数据丢失、设备损坏等
  任何后果的责任。

程序本身只调用游戏自己的函数，不修改游戏逻辑、不伪造网络包、不读写账号凭据；
关闭游戏进程后，注入的模块与补丁一并消失，不留持久改动。

---

## 致谢与许可

本项目是在 [logosama/Sky_NFC_for_PC](https://github.com/logosama/Sky_NFC_for_PC)
基础上改造的（原项目：NFC 读写器 → 手机中转 → 注入）。上游仓库未声明许可证，
再发布前请先确认授权与署名方式，详见 [NOTICE.md](NOTICE.md)。
