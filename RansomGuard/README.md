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

## 说明与边界

- 所有检查均为**只读**，不会禁用服务、修改注册表或删除文件。
- 补丁核查基于 KB 号离线比对；补丁可能被累计更新替代，结果需结合系统版本人工复核。
- canary 检测仅按**文件名/扩展名特征**匹配，存在误报可能，需人工确认。
- 不采集、不存储、不上传任何用户文档内容或凭据。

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
│   └── report.py           # 报告输出
└── data/
    └── cve_catalog.json    # 离线 CVE 目录
```

## 授权与致谢

本项目为独立实现，检测项设计参考了 M-SEC 社区 [D-Eyes](https://github.com/m-sec-org/d-eyes) 的开源思路。仅用于你拥有或已授权管理的 Windows 主机自查；请勿用于未授权系统。
