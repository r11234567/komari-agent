# Linux 流量采集设计

托管模式将网卡用量、socket 工作负载和对端证据分开。网卡用量从接口计数器读取。`cgroup_skb` 按网络命名空间、网卡和 socket cgroup 聚合 RX/TX；其口径不用于从网卡总量扣减。TCX 或 classic TC 保存有界对端环；每个事件只提交规则允许的方向，没有触发的对端不会落盘。Netfilter 丢包信号来自单独的内核诊断程序，缺失时不伪装成零丢包。

托管 helper 在同一个状态目录的 `collector.lock` 内运行，使用既有上传器；同一小时按连续观测段提交，重启或缺口新开段。SQLite 更新同一段的累计修订，拒绝相交段。classic TC 使用固定 priority、handle 和标记回收失效的本项目 filter，不删除 `clsact` 或运维规则。旧手动采集与 `nfpcapd` 继续使用原协议和留存规则。

eBPF 对象嵌入 Agent，两种字节序均需保留。生成入口 [build-traffic-ebpf.sh](../../scripts/ci/build-traffic-ebpf.sh) 默认 clang-18，完整回归包含真实网卡、collector 运行状态和覆盖率。旧内核如何选采集器及版本下限见[手动采集说明](../guides/traffic-monitoring.md#旧内核和原有配置)。
