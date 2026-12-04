# Background Agent (development)

The Agent supports native Windows SCM and a Linux systemd unit. It supports heartbeats and an optional read-only runtime probe. Use a dedicated unprivileged account. No automatic installation or privilege escalation occurs.

## Linux

Create a dedicated system user and group named remote-commander and install the correct architecture binary in /usr/local/bin/remote-commander-agent (root-owned, executable). Create /var/lib/remote-commander owned by the service account with mode 0700. Under that account, pair once with SERVER_URL, DEVICE_ID, DEVICE_NAME and a fresh PAIRING_TOKEN in the environment. Invoke the binary with --config /var/lib/remote-commander/agent.json --pair-only. Remove the pairing token from the environment afterward. Do not store it in a unit or shell history.

Review and install deploy/systemd/remote-commander-agent.service in /etc/systemd/system/. Run systemctl daemon-reload and systemctl enable --now remote-commander-agent. Check systemctl status and journalctl -u remote-commander-agent. Stop with systemctl disable --now remote-commander-agent. Revoking the device in the admin page invalidates its remote credential.

## Windows

Use a dedicated non-administrator service account with Log on as a service permission. Store the binary under a protected directory that the service account cannot modify. Store the paired agent.json in a separate directory whose ACL grants only that account and authorized administrators access. Pair with --config followed by the absolute path and --pair-only while running as that account; clear the pairing environment afterward.

Register a Windows service named RemoteCommanderAgent using Services or New-Service, specifying the exact absolute executable path and --config with the protected credential path. Specify the dedicated account explicitly via -Credential; never omit it (the default may be LocalSystem). Set Automatic startup and configure recovery to restart on failure. Start and stop via Service Control Manager. No console needs to remain open. The native service accepts stop/shutdown events and uses stored credentials only.

The current binaries are unsigned. Validate artifact checksums, inspect account ACLs, and test real service lifecycle before deploying. DPAPI credential encryption, signed installers and live lifecycle verification are still pending. Linux hardening intentionally limits filesystem access; review before adding remote file tools.

## Local installation helpers

Scripts install-agent-linux.sh and install-agent-windows.ps1 register a pre-paired Agent service from a locally supplied binary and independently trusted SHA-256 checksum. They deliberately do not fetch binaries, start services automatically, overwrite existing installations, or grant elevated account privileges. Linux requires an existing dedicated user and owner-only credentials; Windows requires the operator to verify existing filesystem ACLs, service-account group membership and Log on as a service right. Neither script is a production installer or a complete uninstall/upgrade mechanism. Explicitly enable runtime metrics only if wanted: set AGENT_ENABLE_RUNTIME_INFO=true in a reviewed service environment. CI validates script syntax, not installation on a real host.
