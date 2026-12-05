# Agent 插件任务沙箱

适用于通过面板注册的 Linux systemd Agent。Agent 服务必须以 root 运行并完成本机信任固定。本功能使用与 Rescue Helper 相同的受保护安装清单、签名公钥和直连 SSH 的 PAM 校验。现有 Rescue、WebSSH 和普通执行的授权各自独立。

升级 Agent 和 `komari-host` 后，按 Rescue Helper 的 `komari-host trust` 流程固定面板公钥。该命令的 `--service-user` 填写将来降权使用的非 root 账户。当前 Agent 服务仍须使用 root。通过直连 SSH 登录节点，将示例中的清单路径替换为实际安装清单。

```sh
sudo komari-host setup-plugin-sandbox --manifest /etc/komari/services/komari-agent.json
```

该命令通过系统包管理器安装 Bubblewrap 并运行隔离自检。系统需要可用的用户、挂载、进程和网络命名空间，以及 seccomp。自检失败时，面板显示沙箱不可用。每个任务的子进程使用受限 UID/GID 65534、独立挂载和网络命名空间及只读输入。seccomp 禁止探针创建或切换命名空间。

在面板的插件详情勾选该节点并核对插件短名、包 SHA-256 和任务类型。对每台选中的节点分别授权。

```sh
sudo komari-host authorize-plugin-job --manifest /etc/komari/services/komari-agent.json \
  --plugin cpu-steal-monitor --sha256 <package-sha256> --task cpuSteal.sample
```

撤销时重复相同命令并加 `--revoke`。撤销在本机立刻生效，活动任务被取消。面板状态在新的插件流建立后更新。更换插件包需要按新摘要选择目标并重新本机授权。关闭或卸载插件、取消节点选择与撤销包审批会停止对应运行实例的任务。V1 与 V2 都走这套流程。

同一插件包在同一节点需要多项任务时，可重复传入 `--task-ref 名称@版本`。命令在 PAM 前列出本次涉及的全部任务，全部通过检查后一次保存。

## 解锁检测

在每个运行 `mediaUnlock.probe` 的节点，通过直连 SSH 运行安装命令。将示例中的路径换成面板显示的节点安装清单。

```sh
sudo komari-host install-media-unlock --manifest /etc/komari/services/komari-agent.json
```

命令从上游下载 Agent 配套的固定版本（当前为 `v1.9.10-1788951725`），核对 SHA-256 后原子安装。重复运行会复用已验证的文件。32 位 ARM 节点按 CPU 加上 `--arm 5`、`--arm 6` 或 `--arm 7`。该任务需要支持 `--ro-bind-fd` 的 Bubblewrap，Debian 13 上验证过 0.12.0。

主要检测 AI 服务的节点可以加 `--preset ai`，命令会在 PAM 前列出该版本使用的精确 DNS 域名。只有节点还没有策略文件时才会用预设初始化。固定版本中的 DeepSeek 探测直接使用 IP 字面量，仍会被节点代理拦截。上游新增的跳转域名可根据 Agent 日志显式补充。

离线节点可按下表验证发布文件，然后将它以 `root:root`、权限 `0755` 安装为 `media-unlock-test`，放在清单中 `host_tool` 所在的受保护目录。

| Agent 架构 | 可执行文件 SHA-256 |
| --- | --- |
| `386` | `416ca063810f7d106362b70a329aa077ecd65173803d9acaaca3cb0b83cff8f1` |
| `amd64` | `10926e3499781f5648486bd30aab04dd679db6d1a81c9f4eaf064da15aeb43b6` |
| `arm`，`unlock-test_linux_arm5` | `c0bcb9154df006b55bf22a8bef1e00808d1a06829cf928ceb6ab1dab77fe9758` |
| `arm`，`unlock-test_linux_arm6` | `1fb2020f9c3ddc2c09efa55230d56e55733cbaafcb9c6f2f04e7f474b599a85b` |
| `arm`，`unlock-test_linux_arm7` | `0c408f7d875f881ebc18db96312422fbf88df1d9095f5122b6aa00a73aec0a3a` |
| `arm64` | `16bd9d56b448ff690918ab485eb812a40d09e701a7407a8eb3146deac5433ca3` |
| `loong64` | `2e8066f72487b843497629b839f8d03b6c76f41b58a451ae8839c5d89c4cbec9` |

32 位 ARM 要选择与节点 CPU 兼容的产物。沙箱自检会在该节点实际执行程序，通过后才会上报任务可用。

在服务清单的 `host_policy_file` 所在目录创建 `<服务名>.media-unlock.json`，由 root 拥有，模式为 `0600`。例如，仅允许下面几个 AI 探测目的地。

```json
{"hosts":["unlock.icmp.ing","chatgpt.com","claude.ai","copilot.microsoft.com","gemini.google.com","grok.com"]}
```

按需要检测的服务添加完整的小写域名，包括探测实际使用的跳转目的地。节点的出站代理只连接列表内域名解析出的公网地址，并且只放行 TCP 80 和 443。遇到策略拒绝时，运行 `sudo journalctl -u komari-agent -g 'blocked by local destination policy'` 查看实际被拦截的目标和 IP 版本，服务名不同的节点请替换命令里的 `komari-agent`。工具或配置缺失、版本不符、沙箱自检失败时，该任务不可用。

原版 `unlock-test` 26.1024.1 的授权示例。

```sh
sudo komari-host authorize-plugin-job --manifest /etc/komari/services/komari-agent.json \
  --plugin unlock-test --sha256 56b225062068118f33ac7ba711e8298b2ef7ef2227706b68678baa5bbcc54c24 \
  --task mediaUnlock.probe
```

## IPQA 归档同步

`ipqa.readArchive` 从受保护的导出目录读取。用下面的命令从现有 IPQA 数据目录生成导出，将示例路径替换为节点实际路径。命令只复制 `alerts.log` 与 `v4/`、`v6/` 中符合格式的近期归档，遇到符号链接或不合规文件时会保留上一次导出。

```sh
sudo komari-host sync-ipqa-export --manifest /etc/komari/services/komari-agent.json \
  --source /home/ipqa/.ipqa/data
```

手动同步通过后，可在 `/etc/systemd/system/` 中添加 `komari-ipqa-export.service`。`ExecStart` 里的程序、清单和数据目录必须使用该节点的实际绝对路径。

```ini
[Unit]
Description=Prepare IPQA archives for Komari

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/local/bin/komari-host sync-ipqa-export --manifest /etc/komari/services/komari-agent.json --source /home/ipqa/.ipqa/data
```

然后添加 `komari-ipqa-export.timer`。

```ini
[Unit]
Description=Refresh Komari IPQA archive export

[Timer]
OnCalendar=*:0/5
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now komari-ipqa-export.timer
sudo systemctl start komari-ipqa-export.service
```

插件仍需在面板选择此节点，并在此节点单独批准 `ipqa.readArchive`。
