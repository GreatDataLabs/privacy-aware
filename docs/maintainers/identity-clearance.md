# Preliminary project identity and naming clearance

Checked: 2026-12-22. This is a maintainer knock-out review, not legal advice, a comprehensive
trademark search, or a conclusion that the name is available.

## Observations

- A direct PyPI package-index query for the exact distribution name `privacy-aware` returned no
  matching distribution. That only means no public release was found at the time checked; it does
  not reserve the name or establish trademark rights.
- The repository already occupies `GreatDataLabs/privacy-aware`, and the Python import name is
  `privacy_aware`.
- General web/GitHub searches returned other uses of “PrivacyAware,” including privacy/compliance
  business services and software repository names. Those uses create enough collision risk that a
  maintainer search cannot clear the mark.
- No production PyPI project, domain, social handle, or trademark application was registered by
  this work.
- The USPTO explains that clearance requires searching exact, expanded, and similar marks and then
  assessing related goods/services and live status. The USPTO also recommends professional help
  because a database search alone is not comprehensive.

## Release consequence

`PrivacyAware` is **not cleared for an initial public branded release**. Before production PyPI
publication, the maintainers should:

1. retain qualified trademark counsel for US and intended launch jurisdictions;
2. search exact, phonetic, spacing, and confusingly similar marks for relevant software/services;
3. review common-law, company-name, domain, package-index, app-store, and repository uses;
4. reserve the selected distribution name and primary domains only after approval; and
5. record the decision owner, date, jurisdictions, evidence, and approved naming scope.

Until then, the current name is a working alpha identity. A private alpha can continue with this
explicit caveat, but production publication remains blocked.

## Sources

- [USPTO federal trademark searching](https://www.uspto.gov/trademarks/search/federal-trademark-searching)
- [USPTO likelihood of confusion](https://www.uspto.gov/trademarks/search/likelihood-confusion)
- [PyPI project API endpoint checked](https://pypi.org/pypi/privacy-aware/json)
