# APK Size Governance

通用 APK 体积分析工具，提供单包扫描、版本差异、模块归因、重复文件分析、Flutter 资源候选扫描和告警策略。项目规则通过外部配置注入，通用核心不依赖公司 SDK 清单、个人路径或签名信息。

当前公司工程将私有配置集中放在 `config/` 子目录。公开发布工具时只发布 `apk_size.py`、`run.sh`、`README.md` 和 `examples/`，不要发布 `config/`。

## 依赖

- Python 3.9+
- JDK（仅运行 Matrix ApkChecker 时需要）
- Matrix ApkChecker 可选；使用 `--matrix-jar` 或 `MATRIX_APK_CHECKER_JAR` 指定

公开仓库不建议直接提交第三方 fat JAR。应由使用方自行构建或从可信制品库获取，并保留版本、源码地址、许可证和 SHA-256 记录。

## 快速开始

不使用项目配置，仅做通用单包分析：

```bash
./tools/apk-size/run.sh path/to/app.apk \
  --android-root path/to/android-project \
  --skip-matrix \
  --output build/reports/apk-size/current
```

使用项目配置和 Matrix：

```bash
./tools/apk-size/run.sh path/to/app.apk \
  --android-root path/to/android-project \
  --app-module app \
  --flutter-root path/to/flutter-project \
  --config-dir path/to/project/apk-size-config \
  --matrix-jar path/to/ApkChecker.jar \
  --output build/reports/apk-size/current
```

`--config-dir` 按约定读取以下可选文件：

- `owners.json`
- `policy.json`
- `sdk_inventory.json`
- `flutter_asset_allowlist.json`
- `vendor/ApkChecker*.jar`（只能有一个）

配置样例位于 `examples/`。所有配置均可通过对应的独立参数覆盖。

## 版本比较

直接比较两个相同 ABI 的 APK：

```bash
./tools/apk-size/run.sh path/to/current.apk \
  --compare-apk path/to/previous.apk \
  --output build/reports/apk-size/diff
```

从历史目录自动选择版本号更低、ABI 相同的最新 APK：

```bash
./tools/apk-size/run.sh path/to/current.apk \
  --auto-previous \
  --history-root path/to/apk-archive \
  --output build/reports/apk-size/diff
```

也可用 `APK_HISTORY_ROOT` 设置历史目录。`--baseline`、`--compare-apk` 和 `--auto-previous` 只能选择一种。

## 构建产物发现

APK 位于标准 Gradle 输出目录时，工具会根据 `--android-root` 和 `--app-module` 尝试发现 `mapping.txt`、`R.txt`、资源映射和 NDK `llvm-nm`。显式参数优先，`--no-auto-inputs` 可关闭自动发现。

## 输出

- `summary.json`：分组、文件、归属、SDK 清单和扫描状态。
- `report.md`：中文摘要报告。
- `diff.json`：两个 APK 的总体、分组和文件增减。
- `duplicates.json`：基于 APK ZIP 条目 SHA-256 的精确重复文件。
- `flutter-assets.json`：疑似未使用 Flutter 资源，必须人工复核。
- `matrix/`：Matrix 原始 JSON、HTML 和本次配置。

体积超过策略阈值只产生警告并返回成功；工具执行错误才返回非零。Matrix 在大小写不敏感文件系统上可能出现部分扫描，wrapper 会在报告中标注可信度。

## 项目接入边界

通用目录负责确定性分析。项目私有层负责路径、SDK 归属、角色/渠道拆分判断和阈值。AI 可读取 JSON 解释增量与提出建议，但不应替代脚本的事实统计或自动删除资源。
