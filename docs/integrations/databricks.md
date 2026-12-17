# Databricks Unity Catalog and Delta

PrivacyAware includes an offline import contract for one immutable Unity Catalog Delta table
version. It records the Unity Catalog table ID, workspace and metastore IDs, three-part table name,
Delta version, and snapshot timestamp. It does not contact Databricks, validate credentials, inspect
permissions, or prove that the exported metadata is genuine.

An authorized platform job should obtain the identifiers from Unity Catalog and Delta history, then
write a descriptor matching `examples/databricks/snapshot-descriptor.json`. Do not include rows,
column values, secrets, access tokens, or JDBC URLs.

```console
privacy-aware asset import-databricks \
  --descriptor examples/databricks/snapshot-descriptor.json \
  --output databricks-asset.json \
  --json
```

The resulting identity uses:

- asset ID `urn:databricks:table:<table-id>`;
- version `delta-v<version>`;
- snapshot ID `databricks:delta:<table-id>:version:<version>`; and
- a platform identifier containing the workspace, metastore, and three-part table name.

A different Delta version produces a different immutable snapshot ID. Because no local bytes are
available, `privacy-aware verify` reports asset integrity as `NOT_CHECKED` with
`ASSET_NOT_SUPPLIED`. A release policy that requires verified artifact integrity therefore fails
closed. Genuine live validation remains blocked until an authorized workspace and credentialed test
run are available; the checked example is an offline contract, not a live integration claim.
