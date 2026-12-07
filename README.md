# CRXO CLI (@crxo/cli)

See which AI answers need another look before shipping. Compare two commits without running your application, uploading source to CRXO or maintaining a baseline file.

[CLI guide](https://crxo.com/cli) · [npm package](https://www.npmjs.com/package/@crxo/cli) · [Source](https://github.com/robsaric/crxo-cli)

From the repository root with Node 20+ and Git, run `npx @crxo/cli`. The 0.4.0 candidate shows the score when supported, the first issues to review and two optional next steps. Press Enter to finish locally. No upload occurs on Enter. Choose **c** to add advisory CI or **p** to review upload options. Explicit commands, pipes and CI stay noninteractive. Set `CRXO_INTERACTIVE=0` to disable the menu.

For scripts or a full local report, run

```sh
npx @crxo/cli audit
```

This writes AI-TRUST.md and .crxo/ai-trust.json. Inspect both before sharing. A blocker can return exit 1 even when the report was generated. Use --no-write to inspect without writing. Include the @ in the package name. The unscoped crxo package is unrelated.

## Shipping with GitHub Actions

The following integration is a release candidate. The registry version 0.3.1 predates review and still generates the previous workflow. Verify the Action revision is available before use.

Add this step after checkout in an existing build. Fetch both revisions. No CRXO account, token, paid plan or GitHub code scanning setup is needed.

```yaml
permissions:
  contents: read
jobs:
  evidence:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: robsaric/crxo-cli@755ae968fd179e62de4adcfb4e86c61212e0c749
        id: evidence
        with:
          expected: ${{ github.sha }}
          gate: report
```

### Choose one setup

| Goal | Candidate command | Effect |
| --- | --- | --- |
| Try a read-only review | `crxo init --ci --advisory` | Adds crxo-review.yml on PRs, default-branch pushes and manual runs. Findings stay advisory. Technical errors fail. |
| Keep enforcement | `crxo init --ci` | Generates crxo-ai-trust.yml with the crxo-audit job, SARIF upload, blocker and drift enforcement. Optional paid publishing runs after success on main pushes when CRXO_CI_TOKEN exists. |
| Add to your deployment | Use the pinned step above | Keep your pipeline and pass the exact release revisions below. |

Both setup commands skip existing files unless explicitly forced. Review the diff before committing. Avoid --force on customized projects. Advisory setup can coexist with your required job. Never expose publishing credentials to PR jobs. Enforcement needs GitHub code scanning access, a runner supporting Node 24 actions and the matching CLI version on npm. During prerelease testing use the packed candidate locally instead of executing an unpublished npm version.

### Upgrading from 0.3.1

Existing files stay in place. Inspect any workflow using @latest before the registry release and pin the version you have tested. Preserve your branch protection names, target branches, triggers and publishing conditions. New enforcement templates target main for push events. Adapt that branch explicitly if needed. New templates compare a checked-in buyer baseline when present. Otherwise they compare committed trees and require sufficient AI evidence. Default diff compares saved evidence directly. Revised handling of old declarations may surface changes on unchanged code. Review the affected claims, correct old defaults and regenerate the baseline only after review. For diagnostic comparison set CRXO_RESCAN_BASELINE=1 with diff and a Git reference. Eligible legacy commits can then be rescanned under current rules. Explicit report files retain direct comparison. Never automatically replace the approved baseline.

Read the GitHub job summary. Adding another AI provider, for example, prompts a review of provider inventory and retention terms. Only revision IDs, check labels, counts and review guidance go into the summary. People with workflow access can see these. No public page is created or refreshed. A successful advisory run means the review ran. It does not certify the release.

### Compare the actual release

By default the Action scans the checked-out commit against the PR base or push event's previous SHA. On a PR this normally includes the synthetic merge. First pushes and other events produce a snapshot. Missing requested history is an error. For deployments use the actual artifact source SHA and the previous successful release SHA for that environment. Supply both from your release system. Advance that pointer only after a successful deployment.

```yaml
# After checking out the build revision with both commits available.
# Replace the release step references with your pipeline's outputs.
- name: Check release inputs
  env:
    BEFORE: ${{ steps.release.outputs.previous_sha }}
    BUILD: ${{ steps.release.outputs.build_sha }}
  shell: bash
  run: '[[ "$BEFORE" =~ ^[0-9a-f]{40}$ && "$BUILD" =~ ^[0-9a-f]{40}$ ]]'
- uses: robsaric/crxo-cli@755ae968fd179e62de4adcfb4e86c61212e0c749
  with:
    base: ${{ steps.release.outputs.previous_sha }}
    expected: ${{ steps.release.outputs.build_sha }}
    gate: new-blockers
```

Put the step before deployment or make deployment depend on the review job. For an intentional first release use base `none` with report mode. A separate green job does not enforce deployment ordering.

| Policy | When the step stops |
| --- | --- |
| report (default) | Technical errors, including unavailable requested commits and checkout mismatch |
| new-blockers | Also newly blocking rule IDs, missing comparison or insufficient AI evidence |
| blockers | Also any current blocker or insufficient AI evidence. A baseline is optional |
| changes | Also any tracked difference, including improvements, missing comparison or insufficient AI evidence. Existing unchanged blockers alone do not stop this policy |

Start advisory and observe several releases. Compare rule-level changes carefully. A second instance of an already failing rule may leave its state unchanged. Static checks cover supported patterns only. The scanner skips symlinks, submodules, ignored directories and files outside size or depth limits. It cannot establish production behaviour, complete data flows or provider terms.

Outputs are commit, baseline (empty on snapshots), status (insufficient, review, snapshot or unchanged), blockers, new_blockers, changes and controls. Comparison counts are unknown on snapshots. Always check step success. The action requires a runner supporting Node 24 and Git. It ships with its dependencies.

### Other CI systems and local reproduction

With the candidate CLI installed, check out the build revision and run the following from the root. Replace the environment variables with full Git commit IDs. Omit --json for the human-readable review.

```sh
crxo review --base "$PREVIOUS_RELEASE_SHA" --expected "$BUILD_SHA" --gate new-blockers --json
```

For detailed local findings run `crxo audit --commit HEAD`. Optional SARIF is available with `--sarif-out .crxo/crxo.sarif`. Treat detailed artifacts as sensitive. Only upload them to a destination you approve.

## Sharing is optional

The candidate's `preview` command rescans and sends a manifest to CRXO for an unlisted 48-hour link. Anyone with the link can read it. Metadata can include identifiers, paths and findings. Get permission first. Claim credentials now live under ~/.crxo/claims. Check old .crxo/credentials.json files and revoke any exposed credentials. Existing hosted reports require separate authorized setup and publish credentials. A skipped or failed update leaves the prior revision visible. Check its SHA and date.

Where the host enables free pages, run `crxo preview --commit HEAD` to preview the committed tree, ignoring local edits. Open the preview, expand the public page option, select the private claim file using its printed path and review the exact public fields. Confirm and sign in with the matching personal GitHub account or as an organization owner. This checks control of the GitHub name at publication. The scan is supplier-submitted. Copy the link, README badge or HTML from the public page. Publish again to refresh it or use the removal control. Your page can outlive its preview. Copies and cached badges can remain after removal.

Review generated declarations yourself, especially older default policy and region values. No supported AI signal means insufficient evidence. In legacy numeric manifest fields zero is a compatibility sentinel for these scans. Check scope before interpreting numbers. A configuration match is limited evidence.

## Links & Specifications

- **Why CRXO (Ten-Year Thesis)**: https://crxo.com/why
- **26-Rule CLI Specification**: https://crxo.com/cli
- **Read-Only Buyer Verification MCP Server**: https://crxo.com/mcp
- **AI Security Scorecard 2027 (33 Controls)**: https://crxo.com/scorecard-2027
- **Live Reference AI Trust Report**: https://crxo.com/trust/caretrics
- **CRXO Self-Attested Report**: https://crxo.com/trust/crxo
- **Machine-Readable Agent Guide**: https://crxo.com/llms.txt

Operated by Togetheren Inc. d/b/a CRXO (Ottawa, ON, Canada). Co-founded by Rob Saric and Raj Thukral (Certified CISO).

## License

MIT
