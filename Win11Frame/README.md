# RansomGuard GUI

Windows 11 Fluent Design 风格的勒索病毒自查图形工具：Win11Frame 界面框架 + RansomGuard 检测引擎。检测**默认只读**——不修改系统、不读取凭证、不联网上传；防护基线页提供需显式点击的**分级自动修复**。

## 功能

| 页面 | 作用 |
|---|---|
| 概览 | 真实指标卡（高危/中危/通过/检查项）+ 一键全面扫描 + 模块状态 |
| 补丁核查 | 离线 CVE 目录比对，检测 8 项勒索高危漏洞的修复 KB 是否缺失 |
| 防护基线 | 7 项检查 + **分级自动修复**（预览 / 修复 A 级 / 修复 A+B 级） |
| 痕迹检测 | 勒索信文件名与常见加密扩展名扫描，可自定义扫描目录 |
| 报告中心 | 汇总最近一次扫描，导出 JSON / HTML 报告 |
| 设置 | 采集环境状态、主题说明、安全边界 |

扫描在后台线程执行，界面不卡顿；完成后所有页面自动刷新。

### 分级自动修复（防护基线页）

默认只检测不改动。需要修复时，在防护基线页点击按钮：

- **预览修复**：只读列出将改什么、当前值、目标值，不修改系统
- **修复 A 级**：低风险项自动执行（启用防火墙、CFA、禁用 SMBv1、建还原点）
- **修复 A+B 级**：弹确认框后，再执行改注册表的 B 级项（UAC、LSA 保护、RDP-NLA，部分需重启）

**C 级永不自动执行**：安装补丁、关闭 RDP、删除文件、改密码策略。

安全机制：修复前创建系统还原点；每项生成 PowerShell 回滚脚本（保存到临时目录并在完成对话框显示路径）；修复后自动复检剩余项。

## 运行

### 方式一：直接运行 exe（推荐）

双击 `dist/RansomGuard-GUI.exe`。单文件、零依赖，可拷贝到其他 Windows 机器。

### 方式二：源码运行

需要带 tkinter 的标准 Python 3.9+：

```powershell
pip install customtkinter
python app.py
```

> WorkBuddy 内置 Python 不含 tkinter，请用系统 Python（如 `C:\Users\<你>\AppData\Local\Programs\Python\Python313\python.exe`）。

**建议以管理员权限运行**，否则补丁清单与部分注册表项可能读不全。

## 项目结构

```
Win11Frame/
├── app.py                 # 入口：窗口、导航、主题、扫描回调、页面注册
├── services.py            # 业务桥接：后台扫描线程 + 共享报告 + 导出
├── ui/
│   ├── theme.py           # 主题色板
│   ├── widgets.py         # Card / MetricCard / StatusPill / NavButton
│   ├── page.py            # 页面基类
│   └── findings.py        # 检查结果卡片渲染
├── pages/
│   ├── overview.py        # 概览（真实指标）
│   ├── checks.py          # 通用检查页（补丁/基线/痕迹共用）
│   ├── reports.py         # 报告中心
│   └── settings.py        # 设置与说明
├── rguard/                # 内嵌的 RansomGuard 业务引擎
│   ├── core/              # PowerShell 只读采集 + 数据模型
│   ├── modules/           # patch / harden / canary / fixer / report
│   └── data/cve_catalog.json
└── dist/RansomGuard-GUI.exe
```

## 安全边界

- 检测只调用只读 cmdlet（Get-*、Test-*）与注册表读取
- 修复仅在用户显式点击后执行，分级管控，C 级危险操作永不自动执行
- 修复前建还原点、每项生成回滚脚本，全程可恢复
- 不读取账号密码、令牌等凭证信息
- 不联网上传任何数据，报告只写到你指定的本机路径
- 检测结果基于文件名/扩展名/配置特征匹配，请结合人工复核，不构成完整性保证
- 仅用于你拥有或已授权的主机；exe 由 PyInstaller 打包，部分杀软可能误报

## 打包

```powershell
pyinstaller --onefile --windowed --name RansomGuard-GUI --paths rguard --add-data "rguard/data;data" --clean --noconfirm app.py
```

`--add-data` 必须带：CVE 离线目录靠它打进单文件。`app.py --selftest` 可在无界面状态下校验打包完整性（结果写入临时目录 `rguard_gui_selftest.txt`）。

## 底层框架复用

界面层仍是通用的 Win11Frame 框架：继承 `ui.page.Page` 写页面 → 在 `app.py` 的 `PAGES` 注册 → 侧边栏自动出现入口。`ui/` 下的控件（圆角卡片、指标块、状态标签、导航按钮、主题切换）可直接用于其他业务。
