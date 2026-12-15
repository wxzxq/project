# RansomGuard Project

Windows 勒索病毒**补丁核查 + 防护加固**自查工具集。检测**默认只读**；加固修复需显式触发、分级管控、全程可回滚。不读取凭证、不外传数据。

## 子项目

| 目录 | 说明 |
|---|---|
| [`RansomGuard/`](RansomGuard/) | **CLI 工具**：Python 标准库 + PowerShell 只读采集，零第三方依赖。`python main.py scan` 全量自查；`--fix` 分级加固。 |
| [`Win11Frame/`](Win11Frame/) | **GUI 工具**：Windows 11 Fluent 风格界面（customtkinter），接入 RansomGuard 引擎，后台扫描 + 指标卡 + 报告中心 + 分级修复按钮。 |

## 检测能力

- **补丁核查**：离线比对 8 条勒索高危 CVE（EternalBlue / BlueKeep / Zerologon / PrintNightmare 等）与已装 KB
- **防护基线**：SMBv1 / RDP / UAC / 防火墙 / 卷影副本 / LSA 保护 / 受控文件夹访问 7 项
- **痕迹检测**：勒索信文件名与常见加密扩展名扫描
- **统一报告**：控制台 / JSON / HTML，含风险评级与修复建议

## 分级自动修复（可选，默认不启用）

| 级别 | 动作 | 处理方式 |
|---|---|---|
| A | 启用防火墙、启用 CFA、禁用 SMBv1、建还原点 | 自动执行 |
| B | 启用 UAC、LSA 保护、RDP-NLA | 需确认，部分需重启 |
| C | 安装补丁、关闭 RDP、删除文件、改密码策略 | **永不自动执行** |

修复前创建系统还原点，每项生成 PowerShell 回滚脚本，修复后自动复检。

```powershell
# CLI：预览 → 修复
python main.py harden --dry-run
python main.py harden --fix
python main.py harden --fix --yes-b     # 含 B 级确认
```

GUI：防护基线页有「预览修复 / 修复 A 级 / 修复 A+B 级」三个按钮。

## 快速开始

```powershell
cd RansomGuard
python main.py scan --json report.json --html report.html

cd ../Win11Frame
pip install customtkinter
python app.py
```

## 安全边界

- 检测只读；修复仅在显式触发后按分级执行，C 级永不自动
- 不读取账号密码、令牌等凭证；完全离线，不上传数据
- 检测结果基于特征匹配，需结合人工复核，不构成完整性保证
- 仅用于你拥有或已获授权的 Windows 主机

## 致谢

检测项设计参考 M-SEC 社区 [D-Eyes](https://github.com/m-sec-org/d-eyes) 的开源思路，本项目为独立实现（详见 `RansomGuard/LICENSE`）。
