---
name: crosvm-cq-triage
description: Triage ChromeOS CQ and LUCI test/build failures for a given Gerrit CL or LUCI build URL. Supports both Upstream (main branch) tryjobs and Downstream (chromeos branch) CQ runs. Automatically fetches failed tests, logs (logcat, dmesg, syslog), extracts crash traces, and correlates with CL changes.
---

# crosvm CQ & Tryjob Triage Skill

This skill assists with triaging and diagnosing test failures and build breakages for crosvm
changes, supporting both **Upstream (`main` branch)** tryjobs and **Downstream (`chromeos` branch)**
CQ runs.

## When to Use

Use this skill when:

- The user provides a Gerrit CL link (e.g. `https://crrev.com/c/8251572`,
  `https://crrev.com/c/8166523`, or Change ID `8251572`) and asks why CQ / Tryjobs failed or what
  the status is.
- The user provides a LUCI / Milo build or test-results URL (e.g.
  `https://ci.chromium.org/ui/p/.../test-results?...`).
- You need to download and analyze artifacts (`log.txt`, `logcat.txt`, `messages-arcvm`, `dmesg`,
  `messages`) from ResultDB or step logs from Buildbucket.

## Usage

Run the triage script from the repository root:

```bash
python3 .agents/skills/crosvm_cq_triage/scripts/crosvm_cq_triage.py triage "<URL_OR_CHANGE_ID>"
```

### Supported Inputs

1. **Gerrit CL Short URL (Upstream or Downstream)**:

   ```bash
   python3 .agents/skills/crosvm_cq_triage/scripts/crosvm_cq_triage.py triage "https://crrev.com/c/8251572"
   python3 .agents/skills/crosvm_cq_triage/scripts/crosvm_cq_triage.py triage "https://crrev.com/c/8166523"
   ```

1. **Gerrit Full URL or Change ID**:

   ```bash
   python3 .agents/skills/crosvm_cq_triage/scripts/crosvm_cq_triage.py triage "https://chromium-review.googlesource.com/c/chromiumos/platform/crosvm/+/8251572"
   python3 .agents/skills/crosvm_cq_triage/scripts/crosvm_cq_triage.py triage "8251572"
   ```

1. **LUCI Test Results / Build URL**:

   ```bash
   python3 .agents/skills/crosvm_cq_triage/scripts/crosvm_cq_triage.py triage "https://ci.chromium.org/ui/p/chromeos/builders/cq/cq-orchestrator/b8673460640421824609/test-results?q=ExactID%3Atast.arc.AudioValidity.playback_vm"
   ```

1. **Specifying Custom Log Download Directory**: *(Logs are automatically saved to
   `/tmp/crosvm_cq_triage_<user>/<build_id>/` by default)*

   ```bash
   python3 .agents/skills/crosvm_cq_triage/scripts/crosvm_cq_triage.py triage "8251572" --download-dir /tmp/my_triage_logs/
   ```

### Listing Builds for a CL

To list all builds associated with a CL:

```bash
python3 .agents/skills/crosvm_cq_triage/scripts/crosvm_cq_triage.py list-builds "8166523"
```

## Triage Workflow

1. **Execute Triage**: Run the CLI command on the given URL or CL.
1. **Review Summary**:
   - For Upstream: Check the tryjob matrix (`linux_x86_64`, `linux_aarch64`, `linux_riscv64`, etc.)
     and failed step logs.
   - For Downstream: Check the failed test count across boards, systematic fixture failures
     (`arcBooted`), and representative failure reasons.
1. **Inspect Downloaded Logs**:
   - Use `view_file` or `grep_search` to inspect downloaded log files under
     `/tmp/crosvm_cq_triage_<user>/<build_id>/` (`logcat.txt`, `log.txt`, `messages-arcvm`,
     `messages`).
   - Search for fatal signals (`SIGABRT`, `SIGSYS`), abort messages, EGL/DRM probe errors, or kernel
     call traces.
1. **Correlate with CL Changes**:
   - Check modified files in the CL and correlate crash signatures or error logs with the code
     changes.
