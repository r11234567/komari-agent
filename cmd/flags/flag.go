package flags_pkg

type Config struct {
	ServiceManifestFile     string  `json:"-"`
	WindowsAllowServiceExec bool    `json:"windows_allow_service_exec"`
	PingProbeAllowIPs       string  `json:"ping_probe_allow_ips"`
	WorkspaceUsers          string  `json:"workspace_users"`
	TrafficEvidenceInbox    string  `json:"traffic_evidence_inbox"`
	AutoDiscoveryKey        string  `json:"auto_discovery_key" env:"AGENT_AUTO_DISCOVERY_KEY"`           // 自动发现密钥
	ServerName              string  `json:"server_name" env:"AGENT_SERVER_NAME"`                         // 首次自动发现时显示的服务器名称
	DisableAutoUpdate       bool    `json:"disable_auto_update" env:"AGENT_DISABLE_AUTO_UPDATE"`         // 禁用自动更新
	Token                   string  `json:"token" env:"AGENT_TOKEN"`                                     // Token
	Endpoint                string  `json:"endpoint" env:"AGENT_ENDPOINT"`                               // 面板地址
	Interval                float64 `json:"interval"`                                                    // 数据采集间隔，单位秒
	IgnoreUnsafeCert        bool    `json:"ignore_unsafe_cert" env:"AGENT_IGNORE_UNSAFE_CERT"`           // 忽略不安全的证书
	MaxRetries              int     `json:"max_retries"`                                                 // 最大重试次数
	ReconnectInterval       int     `json:"reconnect_interval" env:"AGENT_RECONNECT_INTERVAL"`           // 重连间隔，单位秒
	InfoReportInterval      int     `json:"info_report_interval" env:"AGENT_INFO_REPORT_INTERVAL"`       // 基础信息上报间隔，单位分钟
	IncludeNics             string  `json:"include_nics"`                                                // 仅统计网卡，逗号分隔的网卡名称列表，支持通配符
	ExcludeNics             string  `json:"exclude_nics"`                                                // 统计时排除的网卡，逗号分隔的网卡名称列表，支持通配符
	IncludeMountpoints      string  `json:"include_mountpoints"`                                         // 磁盘统计的包含挂载点列表，使用分号分隔
	MonthRotate             int     `json:"month_rotate"`                                                // 流量统计的月份重置日期（0表示禁用）
	MemoryIncludeCache      bool    `json:"memory_include_cache"`                                        // 包括缓存/缓冲区的内存使用情况
	CustomDNS               string  `json:"custom_dns" env:"AGENT_CUSTOM_DNS"`                           // 使用的自定义DNS服务器
	CFAccessClientID        string  `json:"cf_access_client_id" env:"AGENT_CF_ACCESS_CLIENT_ID"`         // Cloudflare Access Client ID
	CFAccessClientSecret    string  `json:"cf_access_client_secret" env:"AGENT_CF_ACCESS_CLIENT_SECRET"` // Cloudflare Access Client Secret
	EnableGPU               bool    `json:"enable_gpu"`                                                  // 启用基础 GPU 监控
	DetailedGPU             bool    `json:"detailed_gpu"`                                                // 启用详细 GPU 监控
	DisableRemoteControl    bool    `json:"disable_remote_control" env:"AGENT_DISABLE_REMOTE_CONTROL"`   // 禁用远程控制
	ShowWarning             bool    `json:"show_warning" env:"AGENT_SHOW_WARNING"`                       // Windows 上显示安全警告，作为子进程运行一次
	CustomIpv4              string  `json:"custom_ipv4" env:"AGENT_CUSTOM_IPV4"`                         // 自定义 IPv4 地址
	CustomIpv6              string  `json:"custom_ipv6" env:"AGENT_CUSTOM_IPV6"`                         // 自定义 IPv6 地址
	GetIpAddrFromNic        bool    `json:"get_ip_addr_from_nic"`                                        // 从网卡获取IP地址
	HostProc                string  `json:"host_proc" env:"HOST_PROC"`                                   // 容器环境下宿主机/proc目录的挂载点，用于监控宿主机进程
	ConfigFile              string  `json:"config_file" env:"AGENT_CONFIG_FILE"`                         // JSON配置文件路径
	DisableCompression      bool    `json:"disable_compression"`                                         // 禁用传输压缩
	PreferIPVersion         string  `json:"prefer_ip_version" env:"AGENT_PREFER_IP_VERSION"`             // 面板连接优先使用的 IP 版本：4 或 6
	RuntimeStateFile        string  `json:"runtime_state_file" env:"AGENT_RUNTIME_STATE_FILE"`           // 在线配置快照持久化路径
	PrivilegedStateFile     string  `json:"privileged_state_file" env:"AGENT_PRIVILEGED_STATE_FILE"`     // 特权配置状态持久化路径
	ReplayStateFile         string  `json:"replay_state_file" env:"AGENT_REPLAY_STATE_FILE"`             // 已执行指令 nonce 记录路径，防重放
	CredentialsFile         string  `json:"credentials_file" env:"AGENT_CREDENTIALS_FILE"`               // 注册凭据持久化路径

	EnablePluginProbes bool              `json:"enable_plugin_probes"`
	PluginExports      map[string]string `json:"plugin_exports,omitempty"`
}

var GlobalConfig = &Config{Interval: 3}
