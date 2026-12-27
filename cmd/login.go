package cmd

// Enrollment and credential commands.
//
// These exist because an Agent's identity is no longer a token an operator
// pastes into a config file. A pasted token is a bearer secret: anyone who
// reads the file, a backup or a shell history can replay it from anywhere.
// Instead the Agent generates a keypair, a human approves it once in the
// panel, and the resulting credentials are bound to that key.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/enrollment"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/privileged"
	"github.com/komari-monitor/komari-agent/core/statelock"
	"github.com/komari-monitor/komari-agent/dnsresolver"
	"github.com/komari-monitor/komari-agent/requestheaders"
	"github.com/komari-monitor/komari-agent/update"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/spf13/cobra"
)

const enrollmentTimeout = 15 * time.Minute

var (
	loginNoPin                bool
	loginLegacy               bool
	loginFingerprint          string
	loginPreauthToken         string
	reauthFingerprint         string
	reauthPostQuantumEndpoint string
	reauthPostQuantum         bool
)

// credentialsPath resolves where credentials live.
//
// The path is a root-level persistent flag rather than a per-command one so
// that a host storing its identity somewhere non-default does not have to
// repeat the location on every subcommand, and so the running daemon and the
// CLI cannot disagree about which file is authoritative.
func credentialsPath() string { return flags.CredentialsFile }

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Enroll this machine with a Komari panel",
	Long: `Enroll this machine with a Komari panel.

The Agent generates a keypair locally, asks the panel to start an approval,
and prints a link. Open it in a browser, sign in to the panel, and approve
this machine. The Agent polls until you do.

Nothing is sent to the panel that could authenticate as this machine later:
the private key never leaves this host, and the credentials the panel issues
are bound to it.

The approval link requires a panel login every time. That is deliberate — it
is the step where a human decides this machine may join.`,
	Example: `  komari-agent login --endpoint panel.example.com
  komari-agent login --endpoint https://panel.example.com:8443`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		endpoint := flags.Endpoint
		if strings.TrimSpace(endpoint) == "" {
			return errors.New("a panel address is required: pass --endpoint panel.example.com")
		}

		store, err := credentials.Open(credentialsPath())
		if err != nil {
			return loginStoreError(credentialsPath(), err)
		}
		if existing, ok := store.Identity(); ok && existing.AgentID != "" {
			return fmt.Errorf("this machine is already enrolled with %s as agent %s\nrun 'komari-agent logout' first if you want to enroll somewhere else",
				existing.Endpoint, existing.AgentID)
		}
		if err := prepareLoginStore(store.Path()); err != nil {
			return err
		}

		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, enrollmentTimeout)
		defer cancel()

		base := dnsresolver.GetHTTPClientWithPreference(30*time.Second, flags.PreferIPVersion)
		configuredPin := os.Getenv(agenttransport.RootFileEnv) != "" || os.Getenv(agenttransport.PinFileEnv) != ""
		var client *enrollment.Client
		switch {
		case loginLegacy:
			if loginFingerprint != "" || configuredPin {
				return errors.New("--legacy cannot be combined with post-quantum trust settings")
			}
			client, err = enrollment.New(endpoint, base)
		case loginFingerprint == "" && configuredPin:
			client, err = enrollment.NewPostQuantum(endpoint, base)
		case loginFingerprint == "":
			key, fp, discoverErr := enrollment.DiscoverPanelKey(ctx, endpoint, base)
			if discoverErr != nil {
				return discoverErr
			}
			fmt.Printf("Verified HTTPS panel key (SHA-256: %s)\n", fp)
			client, err = enrollment.NewForIdentity(credentials.Identity{Endpoint: endpoint, KeyAlgorithm: signatures.MLDSA65, AgentPanelKey: key}, base)
		default:
			if configuredPin {
				return errors.New("--panel-fingerprint cannot be combined with a panel pin or CA override")
			}
			key, err := enrollment.VerifyPanelFingerprint(ctx, endpoint, base, loginFingerprint)
			if err != nil {
				return err
			}
			client, err = enrollment.NewForIdentity(credentials.Identity{Endpoint: endpoint, KeyAlgorithm: signatures.MLDSA65, AgentPanelKey: key}, base)
		}
		if err != nil {
			return err
		}
		preauthToken := strings.TrimSpace(loginPreauthToken)
		if preauthToken == "" {
			preauthToken = strings.TrimSpace(os.Getenv("KOMARI_PREAUTH_TOKEN"))
		}
		progress := printInstruction
		if preauthToken != "" {
			client.SetPreauthToken(preauthToken)
			progress = func(enrollment.Instruction) {
				fmt.Println("Enrolling with panel pre-authorization token...")
			}
		}
		fmt.Printf("Enrolling with %s\n\n", client.Endpoint())
		identity, err := client.Enroll(ctx, nil, progress)
		if err != nil {
			return err
		}

		if err := store.Save(identity); err != nil {
			return err
		}

		// Trust is established here, on first contact. The operator typed the
		// panel's address by hand, so recording which keys answered is what
		// allows a later substitution to be noticed rather than accepted.
		if !loginNoPin && loginLegacy {
			if err := pinTrust(ctx, client, store, identity); err != nil {
				fmt.Fprintf(os.Stderr, "\nWarning: could not pin the panel's signing keys: %v\n", err)
				fmt.Fprintln(os.Stderr, "Enrollment succeeded. Obtain the panel public key from the approval page and run 'komari-agent trust refresh --public-key'.")
			}
		}

		fmt.Printf("\nEnrolled as agent %s\n", identity.AgentID)
		if enrolled, ok := store.Identity(); ok {
			printPanelSigningKeys(cmd.OutOrStdout(), enrolled.ControlPlaneKeys)
		}
		if installedService == nil && !cmd.Flags().Changed("credentials-file") {
			fmt.Fprintf(cmd.ErrOrStderr(), "Note: no installed service manifest was found; using standalone credentials path %s.\n", store.Path())
		}
		fmt.Printf("Credentials stored at %s\n", store.Path())
		if !identity.RefreshTokenExpiresAt.IsZero() {
			fmt.Printf("Sign-in valid until %s (renewed automatically)\n",
				identity.RefreshTokenExpiresAt.Local().Format("2006-01-02 15:04"))
		}
		if installedService != nil && store.Path() == installedService.CredentialsFile {
			fmt.Printf("\nStart the installed Agent service with: %s\n", installedService.restartCommand())
		} else {
			fmt.Printf("\nStart the Agent with: komari-agent --credentials-file %s\n", shellQuote(store.Path()))
		}
		return nil
	},
}

func askPanelFingerprint(cmd *cobra.Command, endpoint string) (string, error) {
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Sign in at %s/bind and copy the panel SHA-256 fingerprint.\nSHA-256: ", strings.TrimRight(endpoint, "/"))
	fingerprint, err := bufio.NewReader(io.LimitReader(cmd.InOrStdin(), 128)).ReadString('\n')
	if err != nil && (err != io.EOF || strings.TrimSpace(fingerprint) == "") {
		return "", errors.New("provide the panel's verified SHA-256 using --panel-fingerprint")
	}
	return strings.TrimSpace(fingerprint), nil
}

var refreshCmd = &cobra.Command{
	Use:   "refresh",
	Short: "Renew this machine's credentials",
	Long: `Renew this machine's credentials.

The running Agent renews itself, so this is normally unnecessary. Use it when
the Agent has been stopped past its renewal window, or after a panel-side
revocation, to check whether this machine can still authenticate.

If the sign-in has fully expired, this cannot recover it: re-enrolling needs
a human to approve in the panel again. That is the point of an expiry.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := credentials.Open(credentialsPath())
		if err != nil {
			return err
		}
		identity, ok := store.Identity()
		if !ok {
			return errors.New("this machine is not enrolled; run 'komari-agent login' first")
		}
		// The server may have just approved an expired identity. Only its signed
		// refresh response, not a stale local deadline, decides whether it can renew.

		client, err := enrollment.NewForIdentity(identity, dnsresolver.GetHTTPClientWithPreference(30*time.Second, flags.PreferIPVersion))
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
		defer cancel()

		pending, err := store.BeginRefresh()
		if err != nil {
			return err
		}
		renewed, err := client.Refresh(ctx, pending)
		if err != nil {
			return err
		}
		if err := store.CommitRefresh(pending, renewed); err != nil {
			return err
		}
		fmt.Printf("Renewed credentials for agent %s\n", renewed.AgentID)
		if !renewed.RefreshTokenExpiresAt.IsZero() {
			fmt.Printf("Sign-in valid until %s\n", renewed.RefreshTokenExpiresAt.Local().Format("2006-01-02 15:04"))
		}
		return nil
	},
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show this machine's enrollment state",
	Long: `Show this machine's enrollment state.

Reports which panel this machine belongs to, whether its credentials are
current, and which panel signing keys are pinned. Use config show to inspect
persisted configuration.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := credentials.Open(credentialsPath())
		if err != nil {
			return err
		}
		fmt.Printf("Agent version:   %s\n", update.CurrentVersion)
		fmt.Printf("Credentials:     %s\n", store.Path())

		identity, ok := store.Identity()
		if !ok {
			fmt.Println("Enrollment:      not enrolled")
			fmt.Println("\nRun 'komari-agent login --endpoint panel.example.com' to enroll.")
			return nil
		}
		fmt.Printf("Panel:           %s\n", identity.Endpoint)
		fmt.Printf("Agent ID:        %s\n", identity.AgentID)

		now := time.Now()
		switch {
		case identity.RefreshExpired(now):
			fmt.Println("Sign-in:         EXPIRED - run 'komari-agent reauth' to renew this identity")
		case identity.NeedsRefresh(now):
			fmt.Println("Sign-in:         valid, access token renewing")
		default:
			fmt.Println("Sign-in:         valid")
		}
		if !identity.RefreshTokenExpiresAt.IsZero() {
			fmt.Printf("RT idle expiry:  %s\n", identity.RefreshTokenExpiresAt.Local().Format("2006-01-02 15:04"))
		}
		if identity.Generation != nil {
			fmt.Printf("Credential generation: %d\n", *identity.Generation)
		}
		if identity.PendingRefresh != nil {
			fmt.Printf("Refresh recovery: pending since %s\n", identity.PendingRefresh.StartedAt.Local().Format("2006-01-02 15:04"))
		}
		fmt.Printf("Pinned keys:     %d\n", len(identity.ControlPlaneKeys))
		return nil
	},
}

var logoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Remove this machine's stored credentials",
	Long: `Remove this machine's stored credentials.

This only affects this host. The machine stays registered in the panel, so
remove it there as well if you are decommissioning it.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := credentials.Open(credentialsPath())
		if err != nil {
			return err
		}
		identity, ok := store.Identity()
		if !ok {
			fmt.Println("This machine is not enrolled; nothing to remove.")
			return nil
		}
		if err := store.Clear(); err != nil {
			return err
		}
		fmt.Printf("Removed credentials for agent %s\n", identity.AgentID)
		fmt.Printf("The machine is still registered in %s; remove it there too if it is being retired.\n", identity.Endpoint)
		return nil
	},
}

var trustCmd = &cobra.Command{
	Use:   "trust",
	Args:  cobra.NoArgs,
	RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	Short: "Inspect and update the panel signing keys this machine accepts",
	Long: `Inspect and update the panel signing keys this machine accepts.

The Agent verifies that privileged instructions really came from the panel,
rather than from something positioned between them. These are the keys it
checks against.`,
}

var trustShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show the pinned panel signing keys",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := credentials.Open(credentialsPath())
		if err != nil {
			return err
		}
		identity, ok := store.Identity()
		if !ok {
			return errors.New("this machine is not enrolled; run 'komari-agent login' first")
		}
		if len(identity.ControlPlaneKeys) == 0 {
			fmt.Println("No panel signing keys are pinned.")
			fmt.Println("Run 'komari-agent trust refresh --public-key' with the verified panel key.")
			return nil
		}
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "Panel: %s\n\n", identity.Endpoint)
		printPanelSigningKeys(out, identity.ControlPlaneKeys)
		for _, key := range identity.ControlPlaneKeys {
			fmt.Printf("  key id      %s\n", key.KeyID)
			fmt.Printf("  fingerprint %s\n", enrollment.Fingerprint(key))
			if key.NotAfter != nil {
				fmt.Printf("  expires     %s\n", key.NotAfter.Local().Format("2006-01-02"))
			}
			fmt.Println()
		}
		return nil
	},
}

var trustRefreshCmd = &cobra.Command{
	Use:   "refresh",
	Short: "Refresh panel signing trust or install a verified local pin",
	Long: `Refresh a signed trust bundle anchored to the existing local pin.

Use --public-key to install a signing key obtained through a trusted panel
session. Root-managed installations also use a separate local host trust policy.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := credentials.Open(credentialsPath())
		if err != nil {
			return err
		}
		keyValue, err := cmd.Flags().GetString("public-key")
		if err != nil {
			return err
		}
		if strings.TrimSpace(keyValue) == "" {
			identity, ok := store.Identity()
			if !ok || len(identity.ControlPlaneKeys) == 0 {
				return errors.New("no panel signing key is pinned; supply the verified key using --public-key")
			}
			client, err := enrollment.NewForIdentity(identity, dnsresolver.GetHTTPClientWithPreference(10*time.Second, flags.PreferIPVersion))
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
			defer cancel()
			next, err := client.FetchVerifiedTrustBundle(ctx, identity)
			if err != nil {
				return err
			}
			if err := store.ApplyVerifiedTrustBundle(identity, next); err != nil {
				return err
			}
			printPanelSigningKeys(cmd.OutOrStdout(), next.ControlPlaneKeys)
			return nil
		}
		key, err := pinLocalPanelKey(store, keyValue)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Pinned panel key %s\nFingerprint %s\n", key.KeyID, enrollment.Fingerprint(key))
		return nil
	},
}

func pinLocalPanelKey(store *credentials.Store, value string) (credentials.PinnedKey, error) {
	identity, ok := store.Identity()
	if !ok {
		return credentials.PinnedKey{}, errors.New("no stored enrollment found; run komari-agent login first")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(value))
	if err != nil {
		return credentials.PinnedKey{}, errors.New("invalid base64 --public-key")
	}
	if signatures.PublicAlgorithm(raw) != identity.Algorithm() {
		return credentials.PinnedKey{}, errors.New("--public-key must match the signing algorithm of the stored enrollment")
	}
	digest := sha256.Sum256(raw)
	algorithm := int32(identity.Algorithm())
	key := credentials.PinnedKey{
		Algorithm: algorithm,
		Value:     base64.StdEncoding.EncodeToString(raw),
		KeyID:     base64.RawURLEncoding.EncodeToString(digest[:16]),
	}
	err = store.PinTrustBundle([]credentials.PinnedKey{key}, []int32{algorithm}, false, 1)
	return key, err
}

var reauthCmd = &cobra.Command{
	Use:   "reauth",
	Short: "Re-authenticate this machine when its sign-in has expired or been rejected",
	Long: `Re-authenticate this machine when its sign-in has expired or been rejected.

When the refresh token expires (after ~180 days) or is revoked/rejected by
the panel, the Agent can no longer renew itself silently. This command starts
a new device authorization grant that a panel administrator must approve, just
like the original login, but preserves the machine's identity, keypair, and
pinned trust bundle.

Use this instead of 'logout + login' to avoid losing the machine's history
and configuration in the panel.`,
	Example: `  komari-agent reauth
  sudo komari-agent reauth --post-quantum`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if managed, err := managedPQReauth(); err != nil {
			return err
		} else if managed {
			return runManagedPQReauth(cmd)
		}
		store, err := credentials.Open(credentialsPath())
		if err != nil {
			return err
		}
		identity, ok := store.Identity()
		if !ok || identity.AgentID == "" {
			return errors.New("this machine is not enrolled; run 'komari-agent login' instead")
		}
		var privilegeState *privileged.Store
		if reauthPostQuantumEndpoint != "" && (reauthPostQuantum || reauthFingerprint != "" || os.Getenv(agenttransport.PinFileEnv) != "") {
			return errors.New("--pq-endpoint uses the dedicated CA; unset KOMARI_AGENT_PQ_PIN_FILE and omit --post-quantum")
		}
		sameOrigin := reauthPostQuantum || reauthFingerprint != ""
		if (sameOrigin || reauthPostQuantumEndpoint != "") && identity.Algorithm() != signatures.MLDSA65 {
			state, err := privileged.Open(flags.PrivilegedStateFile)
			if err != nil {
				return fmt.Errorf("open privileged state for post-quantum migration: %w", err)
			}
			release, err := statelock.Acquire(state.Path() + ".daemon.lock")
			if err != nil {
				return fmt.Errorf("stop the Agent before reauthenticating on the post-quantum endpoint: %w", err)
			}
			defer release()
			privilegeState, err = privileged.Open(state.Path())
			if err != nil {
				return err
			}
		}
		// A local refresh expiry timestamp cannot tell whether the panel has
		// revoked or rejected the stored refresh token, so never block reauth on
		// a local deadline.

		target := identity
		base := dnsresolver.GetHTTPClientWithPreference(30*time.Second, flags.PreferIPVersion)
		if sameOrigin {
			target.KeyAlgorithm = signatures.MLDSA65
			target.AgentCAFile = ""
			if cmd.Flags().Changed("endpoint") {
				target.Endpoint = flags.Endpoint
			}
			fingerprint := reauthFingerprint
			if fingerprint == "" && (target.Endpoint != identity.Endpoint || (requestheaders.AgentPinFile(identity) == "" && identity.AgentPanelKey == "")) {
				var err error
				fingerprint, err = askPanelFingerprint(cmd, target.Endpoint)
				if err != nil {
					return err
				}
			}
			if fingerprint != "" {
				if os.Getenv(agenttransport.PinFileEnv) != "" || os.Getenv(agenttransport.RootFileEnv) != "" {
					return errors.New("remove panel pin or CA overrides before entering a fingerprint")
				}
				key, err := enrollment.VerifyPanelFingerprint(cmd.Context(), target.Endpoint, base, fingerprint)
				if err != nil {
					return err
				}
				target.AgentPinFile, target.AgentPanelKey = "", key
			}
		}
		if reauthPostQuantumEndpoint != "" {
			target.Endpoint = reauthPostQuantumEndpoint
			target.KeyAlgorithm = signatures.MLDSA65
			target.AgentPinFile = ""
			target.AgentPanelKey = ""
		}
		client, err := enrollment.NewForIdentity(target, base)
		if err != nil {
			return err
		}

		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, enrollmentTimeout)
		defer cancel()

		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "Re-authenticating agent %s with %s\n\n", identity.AgentID, client.Endpoint())
		renewed, err := client.Reauth(ctx, identity, func(instruction enrollment.Instruction) {
			printInstructionTo(out, instruction)
		})
		if err != nil {
			return err
		}

		if err := persistReauthIdentity(store, renewed, privilegeState, out); err != nil {
			return err
		}

		fmt.Fprintf(out, "\nRe-authenticated as agent %s\n", renewed.AgentID)
		keys := renewed.ControlPlaneKeys
		if len(keys) == 0 && strings.HasPrefix(client.Endpoint(), "https://") {
			// For an older enrollment without Agent pins, show the HTTPS
			// endpoint's public bundle without changing either trust store.
			keyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			keys, _, _, _, _ = client.FetchTrustBundle(keyCtx, renewed.AgentID)
		}
		printPanelSigningKeys(out, keys)
		if !renewed.RefreshTokenExpiresAt.IsZero() {
			fmt.Fprintf(out, "Sign-in valid until %s (renewed automatically)\n",
				renewed.RefreshTokenExpiresAt.Local().Format("2006-01-02 15:04"))
		}
		return nil
	},
}

func persistReauthIdentity(store *credentials.Store, renewed credentials.Identity, privilegeState *privileged.Store, out io.Writer) error {
	if err := store.Save(renewed); err != nil {
		return err
	}
	if privilegeState != nil {
		if err := privilegeState.ResetForReenrollment(); err != nil {
			fmt.Fprintf(out, "WARNING: renewed credentials were saved, but failed to reset privileged approval state: %v\n", err)
			fmt.Fprintln(out, "Review and re-approve privileged settings in the panel before resuming privileged operations.")
			return fmt.Errorf("reset privileged approval for post-quantum migration: %w", err)
		}
		fmt.Fprintln(out, "Privileged settings require fresh approval after changing the Agent signing key.")
	}
	return nil
}

func managedPQReauth() (bool, error) {
	if installedService == nil || installedService.Version != hostops.ManifestVersion || installedService.InitSystem != "systemd" ||
		(reauthPostQuantumEndpoint == "" && !reauthPostQuantum && reauthFingerprint == "") {
		return false, nil
	}
	m := hostops.Manifest(*installedService)
	_, err := hostops.ReadTrust(&m)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func runManagedPQReauth(cmd *cobra.Command) error {
	if reauthPostQuantumEndpoint != "" {
		return errors.New("for a managed node, use reauth --post-quantum --endpoint with the panel's public HTTPS origin")
	}
	m := hostops.Manifest(*installedService)
	var options []string
	if cmd.Flags().Changed("endpoint") {
		options = append(options, "--endpoint", flags.Endpoint)
	}
	if reauthFingerprint != "" {
		options = append(options, "--panel-fingerprint", reauthFingerprint)
	}
	if os.Geteuid() != 0 {
		quoted := []string{"sudo", shellQuote(m.Executable), "reauth", "--post-quantum"}
		if m.ServiceName == "komari-agent" && serviceManifestPath == "" {
			quoted[1] = "komari-agent"
		}
		if serviceManifestPath != "" {
			quoted = append(quoted, "--service-manifest", shellQuote(m.ManifestPath))
		}
		for index := 0; index < len(options); index += 2 {
			quoted = append(quoted, options[index], shellQuote(options[index+1]))
		}
		return fmt.Errorf("updating protected Host trust requires root; run %s", strings.Join(quoted, " "))
	}
	args := append([]string{"migrate-pq", "--manifest", m.ManifestPath}, options...)
	if err := hostops.TrustedPath(m.HostTool); err != nil {
		return err
	}
	child := exec.CommandContext(cmd.Context(), m.HostTool, args...)
	child.Stdin, child.Stdout, child.Stderr = cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()
	return child.Run()
}

func printPanelSigningKeys(out io.Writer, keys []credentials.PinnedKey) {
	var shown bool
	now := time.Now()
	for _, key := range keys {
		raw, err := base64.StdEncoding.DecodeString(key.Value)
		algorithm := signatures.PublicAlgorithm(raw)
		if algorithm == 0 || key.Algorithm != int32(algorithm) || err != nil || key.KeyID == "" ||
			now.Before(key.NotBefore) || (key.NotAfter != nil && !now.Before(*key.NotAfter)) {
			continue
		}
		if algorithm == signatures.Ed25519 {
			fmt.Fprintf(out, "Panel signing key ID: %s\nPanel Ed25519 public key (base64): %s\n", key.KeyID, key.Value)
		} else {
			fmt.Fprintf(out, "Panel signing key ID: %s\nPanel ML-DSA-65 public key (base64): %s\n", key.KeyID, key.Value)
		}
		shown = true
	}
	if shown {
		fmt.Fprintln(out, "Compare these public keys with the signing keys shown on the panel's approval page before configuring root host trust.")
	} else {
		fmt.Fprintln(out, "No current panel signing pin is available. View the panel's approval page for its signing keys.")
	}
}

func pinTrust(ctx context.Context, client *enrollment.Client, store *credentials.Store, identity credentials.Identity) error {
	keys, algorithms, requireAll, minimum, err := client.FetchTrustBundle(ctx, identity.AgentID)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("control plane returned an empty trust bundle: no panel signing keys found")
	}
	if err := store.PinTrustBundle(keys, algorithms, requireAll, minimum); err != nil {
		return err
	}
	for _, key := range keys {
		fmt.Printf("Pinned panel key %s\n  fingerprint %s\n", key.KeyID, enrollment.Fingerprint(key))
	}
	return nil
}

func printInstruction(instruction enrollment.Instruction) {
	printInstructionTo(os.Stdout, instruction)
}

func printInstructionTo(out io.Writer, instruction enrollment.Instruction) {
	target := instruction.VerificationURIComplete
	if strings.TrimSpace(target) == "" {
		target = instruction.VerificationURI
	}
	fmt.Fprintln(out, "Open this link and sign in to approve this machine:")
	fmt.Fprintf(out, "\n    %s\n\n", target)
	if instruction.UserCode != "" {
		fmt.Fprintf(out, "Verification code: %s\n", instruction.UserCode)
	}
	if !instruction.ExpiresAt.IsZero() {
		fmt.Fprintf(out, "The link expires at %s.\n", instruction.ExpiresAt.Local().Format("15:04:05"))
	}
	fmt.Fprintln(out, "\nWaiting for approval...")
}

func init() {
	loginCmd.Flags().BoolVar(&loginNoPin, "no-pin", false, "Skip pinning the panel signing keys during enrollment")
	loginCmd.Flags().BoolVar(&loginLegacy, "legacy", false, "Use traditional Agent enrollment on a panel that explicitly allows it")
	loginCmd.Flags().StringVar(&loginFingerprint, "panel-fingerprint", "", "Verified SHA-256 fingerprint shown on the panel's bind page")
	loginCmd.Flags().StringVar(&loginPreauthToken, "preauth-token", "", "Short-lived pre-authorization token issued by the panel's /bind page [env: KOMARI_PREAUTH_TOKEN]")
	reauthCmd.Flags().StringVar(&reauthPostQuantumEndpoint, "pq-endpoint", "", "Reapprove this Agent with an ML-DSA-65 identity on the dedicated HTTPS endpoint")
	reauthCmd.Flags().BoolVar(&reauthPostQuantum, "post-quantum", false, "Reapprove this Agent with an ML-DSA-65 identity on its existing HTTPS origin")
	reauthCmd.Flags().StringVar(&reauthFingerprint, "panel-fingerprint", "", "Migrate or rebind using the verified panel SHA-256 fingerprint")
	reauthCmd.MarkFlagsMutuallyExclusive("post-quantum", "pq-endpoint")
	trustRefreshCmd.Flags().String("public-key", "", "Verified panel signing public key in base64")
	trustCmd.AddCommand(trustShowCmd, trustRefreshCmd)
	RootCmd.AddCommand(loginCmd, refreshCmd, reauthCmd, statusCmd, logoutCmd, trustCmd)
}
