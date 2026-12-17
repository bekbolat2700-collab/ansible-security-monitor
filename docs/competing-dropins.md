## Competing sshd drop-ins

sshd resolves each option from the first file that sets it, in lexical order of
`sshd_config.d/*.conf`. A drop-in that loads before `10-hardening.conf` can
therefore silently override the role's values. The role does not win this
race. It detects the override with `sshd -T` and refuses to continue.

| Scenario | Drop-ins present | Effective `passwordauthentication` (`sshd -T`) | Expected | Result |
|---|---|---|---|---|
| B | `10-hardening.conf`, `50-cloud-init.conf` | `no` | `no` | Role succeeds |
| A | `00-evil.conf`, `10-hardening.conf` | `yes` | `no` | Role fails: "differs from the requested values" |

Both scenarios run in Molecule on Ubuntu 22.04 and 24.04. As a mutation check,
disabling the detection task in `tasks/ssh.yml` makes the test fail with
"The role did not detect the overriding drop-in".
