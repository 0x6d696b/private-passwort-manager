# Jenkins deployment to the Raspberry Pi

The root `Jenkinsfile` checks `main` approximately every two minutes, verifies the checkout, builds native ARM64 images on the Pi, and deploys the existing `private-vault` Compose project. Jenkins can remain on your private network: no GitHub webhook or public Jenkins port is required. Run the job manually once to register polling. A push to `main` then schedules subsequent builds.

## One-time Pi agent setup

If the `vault-ci` account and tools were already prepared, preserve them and continue with the trusted CA and Jenkins configuration below. The source checkout can remain in `/home/pi/private-passwort-manager`; Jenkins uses its own workspace.

Keep the existing Jenkins controller container. Configure a dedicated **host agent** on the Pi, using Jenkins' SSH Build Agents plugin. This avoids installing Docker and build tools inside the controller or mounting the Docker socket into it. Jenkins must be able to SSH to the Pi host from its container.

Create a dedicated account and workspace on the Pi:

```sh
sudo adduser --disabled-password --gecos '' vault-ci
sudo usermod -aG docker vault-ci
sudo install -d -o vault-ci -g vault-ci -m 0700 /var/lib/private-vault-ci
sudo touch /opt/private-vault/.deploy.lock
sudo chown vault-ci:vault-ci /opt/private-vault/.deploy.lock
sudo chmod 0600 /opt/private-vault/.deploy.lock
sudo chgrp vault-ci /opt/private-vault/.env.pi
sudo chmod 0640 /opt/private-vault/.env.pi
```

Preserve the existing `.env.pi` values, particularly hostname, LAN address, and reviewed base-image digests. Do not copy the staging example over a live configuration. `/opt/private-vault` must be traversable by the agent. Configuration stays outside the Jenkins checkout; the script fixes the Compose project name to preserve `private-vault_vault_data` and both Caddy volumes. If your deployment uses another project name or configuration path, adapt the script before enabling this job.

Provision the agent host with Git, a Java runtime supported by your Jenkins version, Node.js 20+ and npm, Python 3.11+, `age`, `curl`, Docker Engine and a current Compose plugin supporting `up --wait`. Install stable Rust with rustfmt and Clippy **as `vault-ci`**, plus `cargo +stable install cargo-audit --locked`. Make the user's Cargo bin directory available in the agent's PATH (for this account, `/home/vault-ci/.cargo/bin`). Confirm all commands work in the noninteractive SSH environment. Tool downloads need outbound HTTPS.

In **Manage Jenkins → Nodes → New Node**, create a permanent agent:

- Remote root: `/var/lib/private-vault-ci`; one executor.
- Label: `private-vault-pi`; usage: only jobs matching the label.
- Launch via SSH to the Pi host, as `vault-ci`, with a dedicated SSH credential stored in Jenkins.
- Pin the Pi's SSH host key using Jenkins' known-hosts or manually supplied key verification strategy; verify its fingerprint through your existing trusted SSH connection.

Install the matching public SSH key in `/home/vault-ci/.ssh/authorized_keys` (directory mode 0700, file mode 0600, owned by `vault-ci`). Keep the private key in Jenkins credentials. Do not disable host-key verification. Set the controller's built-in executor count to zero.

## Pin the existing HTTPS CA and check configuration

The deployment now requires `/opt/private-vault/root.crt`, installed once before deployment. Use the existing public CA certificate already trusted by your Mac/browser. For example, from a trusted SSH session on the Pi:

```sh
vault_ca_file=$(mktemp)
sudo docker exec private-vault-proxy-1 cat /data/caddy/pki/authorities/local/root.crt > "$vault_ca_file"
openssl x509 -in "$vault_ca_file" -noout -fingerprint -sha256
```

Compare this fingerprint with `openssl x509 -in "$HOME/PrivateVaultCertificates/pi-root.crt" -noout -fingerprint -sha256` on the Mac. Once they match, install the public certificate on the Pi:

```sh
sudo install -o root -g vault-ci -m 0640 "$vault_ca_file" /opt/private-vault/root.crt
```

Do not install private CA keys or automatically replace this certificate during deployment. A deliberate CA rotation needs separate verification.

From the updated source checkout on the Pi, run the preflight as the deployment account. Substitute your checkout path if different:

```sh
sudo -u vault-ci sh -c 'cd /var/lib/private-vault-ci && test -r /opt/private-vault/root.crt'
```

The Jenkins pipeline runs `python3 scripts/deploy_pi.py --check` from its own checkout before tests. You can also run that command as `vault-ci` from a readable copy of the repository. It validates Compose configuration, explicit private/loopback IPv4 publication, and digest-pinned base images without building or stopping services. Keep the existing firewall installed; a private binding alone does not enforce source restrictions.

## Secure Jenkins access and GitHub permissions

Use a trusted HTTPS endpoint or an SSH tunnel when entering Jenkins credentials. For the existing private-IP HTTP publication, run on your Mac (substitute your Pi address):

```sh
ssh -N -L 127.0.0.1:18080:192.168.50.10:8080 pi@192.168.50.10
```

Keep it running and open `http://127.0.0.1:18080`. Verify the SSH host key as usual. This encrypts your administrative session; it does not change or disable the original LAN HTTP listener. Restrict that listener separately or put it behind authenticated-network access and HTTPS. Do not expose Jenkins to the internet or disable CSRF protection. Require login, disable anonymous access, restrict job configuration/credential access to administrators, and keep Jenkins and plugins updated. The Docker-enabled agent shares the controller's host, so compromise of a trusted deployment build can also compromise Jenkins on that host.

On GitHub, protect `main` using an active branch ruleset or branch protection, where your account plan supports it:

- Require a pull request and successful `verify` and `container-recovery` checks from the existing GitHub Actions workflow. Select the actual check names shown by GitHub after a run and their GitHub Actions source where available.
- Require the branch to be up to date before merging; block force pushes and deletion. Avoid routine administrator bypasses.
- Require an independent approval when another trusted maintainer is available. A solo maintainer cannot approve their own PR; still use PRs and required checks.

Do not put a GitHub Actions self-hosted runner on the vault Pi for pull requests. GitHub Actions keeps its hosted runners; only the trusted `main` Jenkins job gets deployment access.

For checkout of a private repository, prefer an HTTPS repository URL and a dedicated expiring fine-grained GitHub token limited to this one repository, with **Contents: read-only** (Metadata read is implicit). Store it as a Jenkins username/password credential, using the token as the password; select it in the SCM configuration. Do not put it in the repository URL, Jenkinsfile, shell environment, or Pi `.env.pi`. The agent-launch SSH key is a separate credential. No GitHub write permission or GitHub-to-Pi deployment secret is required.

**Trust boundary:** Docker group access is effectively Pi root access. Anyone who can modify the Jenkinsfile, deployment script, or trusted `main` code can control this host and its vault volumes. Restrict repository writes and Jenkins job configuration; protect `main`. Never run pull requests, forks, or unrelated jobs on this agent. A label is scheduling configuration, not an authorization boundary. Restrict which Jenkins users can create/configure jobs; use a separate agent/host for untrusted builds.

## Create the Jenkins job

Create one ordinary **Pipeline** job (not a multibranch/PR job), named `private-vault-main`:

1. Choose **Pipeline script from SCM → Git** and your repository URL. For a private repo, store a read-only GitHub credential in Jenkins.
2. Set the branch specifier to `*/main`, remote name `origin`, and refspec to `+refs/heads/main:refs/remotes/origin/main`. Enable “Honor refspec on initial clone” if available. Script path: `Jenkinsfile`.
3. Save and run **Build Now** once. Future main changes are detected by polling. Do not enable this same deployment in a second job: concurrent runs are queued within this job; a host file lock also rejects overlapping script deployments.

The checkout is disposable and cleaned each build; keep no secrets there. The revision check catches accidental non-main checkouts; restricting the job's SCM configuration and repository permissions establishes trust before Jenkins executes the Jenkinsfile.

## Deployment behavior and recovery

The job runs client tests/build and npm audit, vendored-source verification, Rust formatting/Clippy/tests/audit, and Python tests. All gates must pass before building deployment images. The existing GitHub checks continue independently. Rust compilation uses one worker to reduce Pi load; builds can still consume substantial RAM, disk, and time. Prefer an SSD and monitor resource use alongside Jenkins and the live vault. The initial build can exceed the two-hour job timeout on a slow Pi; adjust after measuring.

Before the first rollout, verify a fresh **off-Pi encrypted backup** using the existing Mac collector and recovery procedure. Keep this backup process running independently of Jenkins. No production database or private CA is copied into build artifacts.

Images are tagged with the full Git commit. Both images build before stopping the API. The script stops the API, runs migrations under its exclusive database lock, recreates services, and checks `/health` using the independently provisioned `/opt/private-vault/root.crt` and hostname verification. It never deletes volumes, runs `init`/`recover`, or prunes images. API sessions expire on restart; a brief outage is expected. The host-side HTTPS check does not replace a LAN/VPN check from a client.

If build or tests fail, running containers are untouched. If migration fails, the API stays stopped and Jenkins fails. If startup/HTTPS fails, Jenkins fails and services may be partially running. Do not blindly retry destructive recovery commands or automatically roll back an image across schema changes. Review the failed stage and container status privately, fix forward, or restore a verified backup using the recovery guide. The deployment is not atomic across services.

## Release records and manual recovery

The deployment agent automatically creates `/var/lib/private-vault-ci/releases/` with mode 0700, outside its disposable Jenkins workspace. No additional privileges or packages are needed. Do not remove it when cleaning workspaces. Resolved Compose snapshots may contain operational settings, so keep the directory private and snapshot/state files at mode 0600.

After both builds, the script inspects the local linux/arm64 images and freezes a runtime Compose configuration using their exact `sha256` image IDs, without build sections. It saves a `pending` release before stopping the API. Only after migration, startup, and verified HTTPS succeed does it atomically publish `state.json` with the successful `current` release, its timestamp/commit/image IDs, the former `current` as `previous`, and no pending release. Old snapshot directories and images are retained. The first tracked success has no known previous release; it cannot reconstruct the configuration of older deployments. A second successful deployment establishes `previous`.

Use the [operations guide's helper](../OPERATIONS.md#everyday-commands) for manual starts/stops/restarts and inspection:

```sh
sudo python3 scripts/deploy_pi.py --manage status
sudo python3 scripts/deploy_pi.py --manage ps
sudo python3 scripts/deploy_pi.py --manage logs
sudo python3 scripts/deploy_pi.py --manage start
```

These commands use the saved runtime configuration, never the current checkout's Compose files or `.env.pi` image tags. Starts do not build, pull, or migrate. The same lock prevents overlap with Jenkins deployments. Existing low-level Compose commands remain administrator escape hatches and do not receive these protections.

If migration/startup/health verification fails or the process is interrupted, the successful record stays unchanged and `pending` remains. Manual mutation commands then fail closed; `status`, `ps`, and `logs` inspect the pending deployment. A subsequent fixed Jenkins deployment can complete normally and clear the marker. A state-publication error after a healthy startup still fails the job: do not infer that the old record describes running services. Missing or corrupt state must be investigated, not replaced with guessed image tags.

There is deliberately no automatic rollback across database migrations. For manual recovery, first inspect the recorded `pending` and `previous` Compose paths and review schema compatibility. To stop a failed candidate, an administrator can use `sudo docker --context default compose --env-file /dev/null -p private-vault -f /var/lib/private-vault-ci/releases/RECORDED-PENDING-PATH stop api proxy`, substituting the exact `compose` path shown in status. Preserve the data volume and restore a verified backup into a clean volume when required by the existing recovery procedure. A previous snapshot selects old binaries/configuration; it does not restore an old database. Prefer a fixed forward deployment through Jenkins to republish consistent state after recovery. Keep old images and snapshots until recovery is confirmed; monitor disk rather than using global Docker prune on the shared Pi.

Once this change is merged, Jenkins establishes tracking on its next successful deployment. On the Pi, pull the updated scripts and replace any old shell shortcut with the helper in the operations guide. No manual `.env.pi` tag editing is needed for helper commands.

Local tests mock Docker commands to verify deployment ordering, exact image selection, release publication, and failure handling. On December 6, 2026, the owner confirmed successful manual and automatic Jenkins deployments, browser sign-in/unlock/decryption, and release tracking with both running container image IDs matching the recorded current release. These checks do not establish crash durability on the Pi's storage.

## Disposable deployment failure drill

The existing GitHub Actions `container-recovery` job also runs the deployment drill before a PR can merge. It runs on a GitHub-hosted runner, not the live vault Pi. To run locally with Docker Desktop/Engine available, first build browser assets, then run:

```sh
npm --prefix client ci --ignore-scripts
npm --prefix client run build
python3 scripts/validate_containers.py --deployment
```

Add `--recovery --resilience` to run the same combined checks as CI (`age` is required for encrypted recovery). The validator uses Docker's `default` context explicitly, a random `vault-validation-...` project, fresh project-scoped volumes, an unused loopback HTTPS port, an unused Docker subnet, and temporary release records. Isolation checks reject the live project name, external resources, non-project volume/network names, host mounts, and explicit container names. Production `/opt/private-vault` configuration, release records, and vault volumes are never selected. Cleanup removes only that disposable project and its volumes; it does not prune images or other Docker resources. A forced termination of the validator may leave its test resources for manual inspection.

The drill uses the same image-build gate and release-activation functions as production. It establishes a baseline with synthetic encrypted records, then exercises:

- An invalid Dockerfile: actual build failure leaves the existing container ID/start time, release record, and data unchanged.
- A migration command exiting unsuccessfully: the API stays stopped and the release remains pending.
- An invalid server command: startup fails without publishing the candidate as successful.
- An untrusted HTTPS CA: certificate verification fails even with a running API/proxy.

After each activation failure, manual mutation helpers must refuse to run. A forward deployment of the known-good fixture must preserve the previous successful release, clear pending state, serve verified HTTPS, reject unauthenticated access, and retain the complete synthetic vault state. Failure injection is confined to disposable Compose configurations; no failure switches are exposed by the production CLI.

The report is `.validation/deployment-latest.json`, with the overall result, checks, isolated project, and cleanup result. A passing drill does not test destructive schema migrations, production credentials, host power loss, or a Jenkins process/controller outage. The failing migration fixture exits before changing the schema; schema rollback still requires a reviewed migration/restore plan.

Verified locally on December 6, 2026 using Docker Desktop on ARM64 with the reviewed base-image digests from `.env.pi.example`: the deployment-only drill passed all 17 checks, and the combined deployment/encrypted-recovery/resilience drill passed all 27 checks. Both reported successful cleanup. All 64 Python tests and eight client tests also passed. GitHub-hosted execution of the expanded check remains to be verified after pushing the change.

References: [Jenkins Pipeline syntax](https://www.jenkins.io/doc/book/pipeline/syntax/), [Jenkins build security](https://www.jenkins.io/doc/book/security/securing-builds/), [GitHub rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets), [Compose up](https://docs.docker.com/reference/cli/docker/compose/up/).
