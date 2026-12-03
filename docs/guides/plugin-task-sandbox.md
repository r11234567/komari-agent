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
