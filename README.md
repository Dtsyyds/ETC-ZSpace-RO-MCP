# ETC ZSpace RO MCP

V1.7.1 的只读科研资料服务源码。它在 Ubuntu 工作站上为团队共享目录建立本地索引，通过 MCP 提供查询、文档检索、传感器数据读取和三维成果预览。

**这个仓库用于代码留存、开发和隔离测试。** 现场地址、目录别名和硬件标识已替换，生产操作默认关闭。请保留安装现场独有的配置和校验记录，避免用仓库目录覆盖在线服务。

## 代码入口

| 目录 | 主要内容 |
| --- | --- |
| [ETC-ZSpace-RO-v1.7.1](ETC-ZSpace-RO-v1.7.1/) | `start.sh stdio` 经 Gateway 启动查询进程。还包括受限解析器、传感器解码、目录与正文同步、空间数据读取和依赖清单。 |
| [ETC-ZSpace-deploy-next](ETC-ZSpace-deploy-next/) | 版本管理、预检、单实例监督、交互授权代码、模拟客户端和用户服务模板。 |
| [ETC-ZSpace-recovery-20261224](ETC-ZSpace-recovery-20261224/) | 挂载身份检查、故障诊断、恢复保护与测试。 |
| [ETC-storage-20261228](ETC-storage-20261228/) | 存储检查、单写者同步、索引发布、保留最近三代快照和故障回退逻辑。 |
| [tests](tests/) | 校验仓库，使用临时数据库和合成文件进行离线回归。 |

## 31 个只读工具

参数、描述和只读标记见 [完整工具定义](ETC-ZSpace-deploy-next/releases/1.7.1.tools.json)。该文件保留了 V1.7.1 的原始字节。

| 功能 | 工具 |
| --- | --- |
| 挂载和资源目录 | `nas_status`、`team_overview`、`project_overview`、`catalog_search`、`read_file_range` |
| 实验与 MCAP | `list_batches`、`run_summary`、`mcap_probe`、`topic_summary`、`eddy_window`、`quality_summary` |
| 正文、压缩包与媒体 | `file_info`、`read_content`、`search_content`、`archive_list`、`media_preview` |
| 多传感器 | `sensor_overview`、`sensor_window`、`sensor_sample`、`aligned_samples` |
| 科研成果与来源 | `research_catalog`、`asset_metadata`、`trace_origin` |
| 几何与 BEV | `geometry_info`、`geometry_sample`、`geometry_preview`、`bev_overview`、`bev_window`、`bev_preview` |
| 已授权结果 | `result_info`、`result_window` |

计算模块的源文件随工程保存。只读入口没有提交计算任务的工具。示例授权关闭了本地和网页计算，也没有附带任何已发布结果。

## 从干净的检出目录验证

在仓库根目录，用 Python 3.12 和 Bash 核对 SHA-256、语法、版本描述和只读工具定义。

```bash
python3 -IB tests/verify.py
```

完整测试使用 Ubuntu 24.04 x86_64、独立 Python 3.12 虚拟环境、Bubblewrap、libseccomp、Landlock 和可用的用户命名空间。请使用普通用户。创建依赖环境需要本地依赖源或软件包下载权限，测试过程无需访问 NAS 和 Tunnel。

```bash
umask 077
/usr/bin/python3 -m venv .venv
.venv/bin/python -I -m pip install -r ETC-ZSpace-RO-v1.7.1/requirements.txt
/usr/bin/python3 -IB tests/verify.py --venv "$PWD/.venv"
```

测试会在临时副本中加载示例版本，通过真实 Gateway 执行初始化、工具发现、挂载缺失和无效参数检查。解析测试把合成文本的只读文件描述符交给工程自带的独立沙箱。存储测试使用临时 SQLite、模拟设备和模拟服务，覆盖中断恢复、互斥、容量、快照保留及回退。这里没有连接真实 NAS、执行真实切换或进行网页端验收。

## 现场配置与边界

- 共享来源采用示例值 `//192.0.2.10/example-share`。目录入口仍为 `/mnt/zspace/public`，要求专用 CIFS/SMB3 只读挂载及 `ro,nosuid,nodev,noexec`。保留了挂载身份、路径和文件版本检查。
- 示例主目录为 `/home/mcp-example`，存储检查含示例 UUID 和设备布局。历史目录别名、检索探针、实验验收门槛等已改为示例。单元和绝对路径需按目标主机独立审核。
- `*.example.json`、`worker.example.sha256` 仅描述本仓库的模板。管理器示例关闭生产权限，客户端和旧版程序指纹留空为全零。上线前必须独立登记实际部署、双版本回退环境、程序摘要、私有授权及索引。不要直接启用这里的单元。
- 仓库不包含生产注册表、隧道配置、账户凭据、签名种子、现场授权、虚拟环境、真实资料、索引、运行日志或历史备份。配置变更和现场校验记录应保存在仓库外。
- [SHA256SUMS](SHA256SUMS) 覆盖本次源码快照中除清单自身以外的所有文件。修改代码后需要重新核对受影响的发布描述、清单和测试。

本次导入是独立源码快照。更新仓库不会自动更新生产服务。
