# Changelog

## 1.2.99

相比 `1.2.98`：

- **Agent、Host 和 Rescue 控制面**支持连接主控的专用后量子入口，使用 TLS 1.3、X25519MLKEM768 密钥交换、ML-DSA-65 链路和节点身份，并验证主控的 ML-DSA-65 签名控制消息。Rescue 迁移时同步请求地址及出站放行地址，并移除旧入口的 Cloudflare Access 凭据。
- **发布验签**为同一组二进制提供 Ed25519 `*.release.json` 和 ML-DSA-65 `*.release.pq.json` 清单。后量子安装或升级需通过独立渠道获取并固定发布公钥，用 `KOMARI_RELEASE_PQ_PUBLIC_FILE` 指定。安装脚本需要启用 ML-DSA-65 的 OpenSSL 3.5 或更新版，Windows 使用系统安装的 Git for Windows。传统节点可继续使用 Ed25519 清单。
- **Linux 运维**改进 SELinux 主机的新装路径及受信服务清单诊断。QGA 审计（Dev）增加执行状态查询事件，并兼容尚未接收该事件的旧主控。

### 迁移说明与建议

先升级主控到 `2.4.9`。在主控开启传统兼容窗口后，先选择可现场恢复的节点验证升级。停止 Agent 与已安装的 Rescue，保留凭据和服务状态，在原服务账号下使用 `reauth --pq-endpoint` 和独立分发的 Agent CA 重新登记，审批时绑定原 UUID。Linux Host 需同时执行 `trust --migrate-pq`，特权和 Rescue 需要重新审批。核对遥测、终端、双向文件传输及辅助服务后再扩大范围。详细步骤和回滚见[后量子迁移指南](https://github.com/r11234567/komari/blob/2ef228c26b51b746bc291e0b204b1fee80b8409d/docs/agent-post-quantum.md)。

Agent CA 与发布签名公钥各自独立。发布公钥标识为 `komari-release-pq-c6fd79e85473999a`，原始 ML-DSA-65 公钥字节的 SHA-256 为 `c6fd79e85473999a535859ff95e1f4325a0e00d03a210cc2b25efdef4a12ca31`。在节点首次信任时，应通过独立可信渠道核对指纹。

[完整变更：1.2.98 → 1.2.99](https://github.com/r11234567/komari-agent/compare/1.2.98...1.2.99)

For each stable release, add a `## <version>` section with the important changes,
compatibility notes, and any actions required before upgrading.
