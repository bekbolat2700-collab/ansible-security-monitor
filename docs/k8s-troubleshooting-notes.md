# Kubernetes troubleshooting lab notes

Hands-on practice in a Killercoda playground cluster (lab environment, not production).

Order of diagnosis: `kubectl get` -> `kubectl describe` (Events, Last State) -> `kubectl logs` (`--previous`).

| Symptom | How to see the cause | Cause in the lab | Fix |
|---|---|---|---|
| CrashLoopBackOff | `describe pod`, `logs --previous`, Exit Code | container exits with code 1 | fix the command / app |
| ImagePullBackOff | `describe pod`, Events | image tag does not exist in the registry | correct image name or tag |
| OOMKilled (exit 137) | `describe pod`, Last State | memory limit 50Mi, process wants 200M | raise limit or fix the leak |
| Service has no endpoints | `get endpointslices -l kubernetes.io/service-name=<svc>` | Service selector `app=wrong` does not match pod labels `app=web` | patch the selector |

Notes:
- Exit code 137 = 128 + 9 (SIGKILL).
- `requests` is what the scheduler reserves, `limits` is the hard cap (memory over limit = OOMKilled, CPU over limit = throttling).
- Endpoints is deprecated since v1.33, use EndpointSlice.
