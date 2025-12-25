# CNVD漏洞信息

增强版CNVD爬虫，支持页面区间爬取、断点续传、错误重试等功能。

## 功能特性

- ✅ **页面区间爬取**: 支持指定起始页和结束页
- ✅ **断点续传**: 支持从上次中断处继续爬取
- ✅ **错误重试**: 每个请求支持最多N次重试
- ✅ **进度保存**: 自动保存爬取进度，防止数据丢失
- ✅ **详细日志**: 完整的日志记录和进度显示
- ✅ **无头模式**: 支持有头/无头浏览器模式
- ✅ **异常处理**: 完善的异常捕获和错误处理

## 安装依赖

```bash
# 安装Python依赖
pip install -r requirements.txt

# 安装Playwright浏览器
playwright install chromium
```

## 使用方法

### 基本用法

```bash
# 爬取第1页（默认）
python CNVD.py

# 爬取第1-10页
python CNVD.py --start 1 --end 10

# 爬取第50-100页
python CNVD.py --start 50 --end 100
```

### 高级用法

```bash
# 使用无头模式（不显示浏览器窗口）
python CNVD.py --start 1 --end 10 --headless

# 设置最大重试次数为5次
python CNVD.py --start 1 --end 10 --retries 5

# 从上次中断处继续爬取
python CNVD.py --start 1 --end 100 --resume

# 组合使用多个参数
python CNVD.py --start 1 --end 100 --headless --retries 5 --resume
```

### 命令行参数说明

| 参数           | 类型 | 默认值 | 说明                   |
| -------------- | ---- | ------ | ---------------------- |
| `--start`    | int  | 1      | 起始页码（包含）       |
| `--end`      | int  | 1      | 结束页码（包含）       |
| `--retries`  | int  | 3      | 每个请求的最大重试次数 |
| `--headless` | flag | False  | 使用无头模式运行浏览器 |
| `--resume`   | flag | False  | 从上次中断处继续爬取   |

### 查看帮助

```bash
python CNVD.py --help
```

## 输出文件

爬虫会在 `result/` 目录下生成以下文件：

- `vul_cnvd_items.json` - 漏洞链接列表
- `vul_cnvd_details.json` - 漏洞详细信息
- `progress.json` - 爬取进度记录

## 断点续传说明

当爬取过程中断（如网络错误、手动停止等），程序会自动保存进度到 `result/progress.json`。

使用 `--resume` 参数可以从上次中断处继续：

```bash
# 第一次爬取（假设在第50页时中断）
python CNVD.py --start 1 --end 100

# 继续爬取（会跳过已完成的1-50页）
python CNVD.py --start 1 --end 100 --resume
```

**注意**: 使用 `--resume` 时，`--start` 和 `--end` 参数应与上次保持一致。

## 错误处理

- 每个请求失败后会自动重试（默认3次）
- 失败的URL会记录在 `progress.json` 的 `failed_urls` 中
- 可以通过增加 `--retries` 参数提高重试次数

## 性能建议

1. **首次爬取**: 建议不使用 `--headless`，可以观察浏览器行为
2. **大批量爬取**: 使用 `--headless` 提高性能
3. **网络不稳定**: 增加 `--retries` 参数（如 `--retries 5`）
4. **分批爬取**: 建议每次爬取不超过100页，避免单次运行时间过长

## 示例场景

### 场景1: 首次爬取前100页

```bash
python CNVD.py --start 1 --end 100 --retries 5
```

### 场景2: 继续爬取101-200页

```bash
python CNVD.py --start 101 --end 200 --headless --retries 5
```

### 场景3: 从中断处恢复

```bash
# 假设在爬取1-100页时中断
python CNVD.py --start 1 --end 100 --resume --headless
```

## 注意事项

1. CNVD网站可能有反爬虫机制，建议：

   - 不要设置过大的页面区间
   - 适当增加重试次数
   - 避免频繁爬取
2. 爬取速度：

   - 每个页面之间有1秒延迟
   - 每个漏洞详情之间有1秒延迟
   - 可根据需要在代码中调整
3. 数据保存：

   - 所有数据以追加模式保存
   - 不会覆盖已有数据
   - 建议定期备份 `result/` 目录

## 故障排查

### 问题1: ModuleNotFoundError

```bash
# 解决方法：安装依赖
pip install -r requirements.txt
playwright install chromium
```

### 问题2: 进度文件损坏

```bash
# 删除进度文件重新开始
rm result/progress.json
```

## 技术栈

- **Python 3.7+**
- **Playwright**: 浏览器自动化
- **lxml**: HTML解析
- **requests**: HTTP请求
- **argparse**: 命令行参数解析
