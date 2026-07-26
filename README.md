# Fastjson JDK 17 comparison

本目录是 `fastjson 1.2.83`、fastjson2 1.x 兼容包 `2.0.62`、原生 `fastjson2 2.0.62` 的可复现实验。

完整中文结论、差异矩阵和两条升级路径的全项目排查清单见 [REPORT.md](REPORT.md)。

只有一天处理多个微服务时，可直接使用 [FASTJSON_UPGRADE_STATIC_SCAN.md](FASTJSON_UPGRADE_STATIC_SCAN.md) 中的静态关键字、风险优先级和修改示例。

运行：

```powershell
.\run-comparison.ps1 -JdkHome F:\jdk17
.\run-benchmarks.ps1 -JdkHome F:\jdk17
```

扫描真实项目：

```powershell
.\scan-project.ps1 -Root C:\path\to\project
```

## Python 静态扫描器（内网 Windows/Linux）

只需复制 `scan_fastjson_upgrade.py`；规则已内置，不依赖本仓库其他文件。机器需有 Python 3（推荐 3.12）。生成 XLSX 时，再把 `openpyxl 3.1.5`、`et_xmlfile 2.0.0` 一并复制，并将它们的父目录传给 `--dependency-dir`；`itcl` 不需要。

Windows PowerShell：

```powershell
python .\scan_fastjson_upgrade.py C:\code\all-services `
  -o C:\reports\fastjson `
  --dependency-dir C:\python-deps `
  --scan-archives
```

Linux：

```bash
python3 ./scan_fastjson_upgrade.py /data/all-services \
  -o /data/fastjson-report \
  --dependency-dir /opt/python-deps \
  --scan-archives
```

只需要 CSV/JSON 时无需第三方依赖，追加 `--formats csv,json` 即可。详细参数、输出字段和退出码见 [Python 静态扫描器说明](STATIC_SCANNER_README.md)。

脚本固定使用 JDK 17、从 Maven Central HTTPS 下载精确 JAR 并校验 SHA-1。生成物位于 `results/`。
