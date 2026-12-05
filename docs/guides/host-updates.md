# Agent Host 管理与更新

Agent daemon 不自更新。用本机 `komari-host` 的签名更新流程，按[发布流程](../development/release.md)选发布版本和签名清单。先通过 `komari-host --help` 核对版本支持的命令，确认安装、账户、凭据路径及权限，再在维护窗口操作。旧的 `--disable-auto-update` 只为既有配置兼容，不能启用已经移除的功能。

更新失败时保留事务状态和日志，先用 Host 的状态与恢复入口辨别执行阶段，按[恢复说明](recovery.md)处理。不要用缺少签名附件的二进制覆盖 Host 或删除已有设备凭据。

[各开发阶段的历史细节](../history/README.md)。

要一并准备 QGA 操作审计，可在 Linux systemd 节点的安装或升级命令后加 `--install-qga-audit`。在同一次真实 SSH 会话中完成 PAM 确认后，安装器会启用独立 helper 的 socket；管理员再用面板开关选择是否上报。纯监控安装不需要此参数，已撤销的本机许可不会因普通升级被重新开启。


Linux systemd 安装器为已经配置 Host 信任的节点启用 `komari-trust-renew-<service>.timer`。Host 以本机钉扎的旧密钥独立验证主控签名的轮换链，在轮换宽限期内保存新密钥，并在需要时重启原本运行的 Agent 和 Rescue。轮换应留出足够宽限期供离线节点赶上。手动管理的安装可以执行 `sudo komari-host renew-panel-trust --enable-timer`。已部署的外部公钥文件仍由本机管理员管理。已经错过宽限期或更换到无签名继承关系的密钥时，使用本机管理员核验的指纹更新信任。
