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

脚本固定使用 JDK 17、从 Maven Central HTTPS 下载精确 JAR 并校验 SHA-1。生成物位于 `results/`。
