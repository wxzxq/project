# RansomGuard

Windows 勒索病毒**补丁核查 + 防护加固**自查工具。只读检测，输出风险评级与修复建议，不修改系统、不读取凭证、不外传任何数据。

## 设计目标

针对勒索病毒最常利用的入口做快速自查：

1. **补丁核查**：离线比对勒索高危 CVE 与本机已安装补丁
2. **防护基线**：检查 SMBv1 / RDP / UAC / 防火墙 / 卷影副本 / LSA 保护 / 受控文件夹访问
3. **痕迹检测**：扫描勒索信文件名与被加密文件扩展名特征
4. **统一报告**：控制台 + JSON + HTML，附修复建议与风险评级

## 技术栈

Python 3.9+ 标准库（零第三方依赖）+ PowerShell 只读采集。之所以用混合方案：本机无需编译、Windows 系统信息由 PowerShell 原生 cmdlet 精确读取。

## 使用

```powershell
# 全量自查（推荐）
python main.py scan

# 单项检查
python main.py patch
python main.py harden
python main.py canary

# 导出报告（JSON / HTML）
python main.py scan --json report.json --html report.html

# 指定 canary 扫描目录
python main.py canary --roots C:\Users\Public D:\data
```

退出码：`0` = 无高危，`2` = 发现 CRITICAL/HIGH（便于 CI 集成）。

## 分级自动修复（可选，默认不启用）

检测默认**只读**。加 `--fix` 才会执行加固修复，按风险分三级：

```powershell
python main.py harden --dry-run          # 只预览将修复什么，不改系统
python main.py harden --fix              # 执行 A 级（低风险，自动）
python main.py harden --fix --yes-b      # 执行 A+B 级（B 级改动注册表，部分需重启）
python main.py scan --fix --rollback C:\rollback.ps1   # 指定回滚脚本路径
```

| 级别 | 动作 | 处理方式 |
|---|---|---|
| **A** | 启用防火墙、启用受控文件夹访问(CFA)、禁用 SMBv1、建还原点 | 自动执行 |
| **B** | 启用 UAC、启用 LSA 保护、RDP 强制 NLA | 需 `--yes-b` 确认，部分需重启 |
| **C** | 安装补丁、关闭 RDP、删除文件、改密码策略 | **永不自动执行** |

安全机制：修复前尝试创建系统还原点；每项记录原值并生成 PowerShell 回滚脚本（改前状态可恢复）；修复后自动复检剩余项。修复全程有操作日志。

## 说明与边界

- **检测默认只读**，不会禁用服务、修改注册表或删除文件；只有显式 `--fix` 才写。
- 补丁核查基于 KB 号离线比对；补丁可能被累计更新替代，结果需结合系统版本人工复核。
- canary 检测仅按**文件名/扩展名特征**匹配，存在误报可能，需人工确认。
- 不采集、不存储、不上传任何用户文档内容或凭据。
- 自动修复仅用于你拥有或已授权的主机；执行前建议先备份关键数据。

## 目录结构

```
RansomGuard/
├── main.py                 # CLI 入口
├── core/
│   ├── collector.py        # PowerShell 只读采集封装
│   └── models.py           # 数据模型
├── modules/
│   ├── patch.py            # 补丁/CVE 核查
│   ├── harden.py           # 防护基线
│   ├── canary.py           # 勒索痕迹检测
│   ├── fixer.py            # 分级加固修复（A/B/C + 回滚）
│   └── report.py           # 报告输出
└── data/
    └── cve_catalog.json    # 离线 CVE 目录
```

## 授权与致谢

本项目为独立实现，检测项设计参考了 M-SEC 社区 [D-Eyes](https://github.com/m-sec-org/d-eyes) 的开源思路。仅用于你拥有或已授权管理的 Windows 主机自查；请勿用于未授权系统。
