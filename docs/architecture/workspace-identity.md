# Workspace OS accounts

Workspace assignments require an explicit OS username and workspace scope.
Unix Agents execute PTYs and stateful file workers as that user, including its
supplementary groups. The Agent process never changes its own UID. Child
environments exclude Agent tokens and configuration secrets.

A root Agent may select an existing non-root account. A non-root Agent can only
select itself. Set `KOMARI_WORKSPACE_USERS=alice,bob` in the Agent service to
restrict the available usernames. When a local list is configured, it also
applies to explicit root login. Do not expose this list through the remote
panel. The Agent binary and its parent directories must be executable and
traversable by the selected account.

On Linux, after the node has approved root access and applied that setting,
WebSSH still starts as the selected user. The session can use the host's
existing sudo policy, including any password prompt and command restrictions.
Komari does not grant sudo rights or edit sudoers. Explicit root login still
requires the same approval. Without it, ordinary WebSSH sessions block setuid
and file capabilities with `NoNewPrivileges`. Revoking the approval closes
sessions opened with it; open a new session to use changed permissions.
The remote execution switch is independent.

The official Windows Agent install supports monitoring and ordinary
configuration only; it does not support privileged delivery or WebSSH.
The server rejects old Agents at the workspace identity handshake.
File operations use the isolated FileService worker.

File workers are isolated per workspace authorization so transfers retain their
in-memory chunk state. Cancellation stops that workspace worker; concurrent
operations in it may also need retrying. Idle workers are reclaimed. This does
not add ACL/xattr/hard-link metadata preservation.

For upload/download streams, a parent-owned loopback relay exposes only one
fixed transfer to the worker and closes with that request. The parent keeps
the long-lived Agent token, uses the existing authenticated data-plane route,
and never sends its config or credential-bearing upstream URLs to the child.

All tests/builds run on GitHub-hosted Actions. The focused identity checkpoint
checks actual root-to-nonroot filesystem permissions, as well as race tests,
without starting the complete panel or running E2E. Logs are always uploaded.
