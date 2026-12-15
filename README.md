# RansomGuard Project

Windows 勒索病毒**补丁核查 + 防护加固**自查工具集。所有检查均为**只读**——不修改系统、不读取凭证、不外传任何数据。

## 子项目

| 目录 | 说明 |
|---|---|
| [`RansomGuard/`](RansomGuard/) | **CLI 工具**：Python 标准库 + PowerShell 只读采集，零第三方依赖。`python main.py scan` 即可全量自查，输出 JSON/HTML 报告。 |
| [`Win11Frame/`](Win11Frame/) | **GUI 工具**：Windows 11 Fluent 风格图形界面（customtkinter），已接入 RansomGuard 检测引擎，后台扫描 + 指标卡 + 报告中心 + 主题切换。 |

## 检测能力

- **补丁核查**：离线比对 8 条勒索高危 CVE（EternalBlue / BlueKeep / Zerologon / PrintNightmare 等）与已装 KB
- **防护基线**：SMBv1 / RDP / UAC / 防火墙 / 卷影副本 / LSA 保护 / 受控文件夹访问 7 项
- **痕迹检测**：勒索信文件名与常见加密扩展名扫描
- **统一报告**：控制台 / JSON / HTML，含风险评级与修复建议

## 快速开始

```powershell
# CLI
cd RansomGuard
python main.py scan --json report.json --html report.html

# GUI（需带 tkinter 的 Python，pip install customtkinter）
cd Win11Frame
python app.py
```

## 安全边界

- 只读检测：不禁用服务、不改注册表、不删文件
- 不读取账号密码、令牌等凭证
- 完全离线，不联网上传任何数据
- 检测结果基于特征匹配，需结合人工复核，不构成完整性保证
- 仅用于你拥有或已获授权的 Windows 主机

## 致谢

检测项设计参考 M-SEC 社区 [D-Eyes](https://github.com/m-sec-org/d-eyes) 的开源思路，本项目为独立实现（详见 `RansomGuard/LICENSE`）。
