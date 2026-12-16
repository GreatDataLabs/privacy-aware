# Great-Generator upstream handoff

PrivacyAware ships and tests the companion producer functions in
`privacy_aware.integrations.great_generator` against the real Great-Generator 0.1.8 package. The
upstream repository did not expose a PrivacyAware hook at inspected commit
`1d4ef6f381751cd927117da56ac9a85f50fa3e25`.

`0001-add-privacy-aware-producer-hooks.patch` is the remaining upstream action. It adds two opt-in
convenience functions and a `privacy` extra without altering current generation functions or return
types. Apply it only after the PrivacyAware distribution/version constraint is available to
Great-Generator CI:

```bash
git apply --check 0001-add-privacy-aware-producer-hooks.patch
git apply 0001-add-privacy-aware-producer-hooks.patch
```

The patch has not been applied, pushed, or published. Great-Generator maintainers still need to
review it, add cross-repository integration CI, and authorize the external repository change.
