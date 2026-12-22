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

## Databricks job consumer

`examples/databricks/release_gate.py` is a fail-closed Python task for a Databricks job. It reads an
asset, passport, policy, and consumer trust store from paths available to the job, re-verifies the
current asset immediately before evaluation, and raises an error for every outcome other than
`PASS`. The companion `examples/databricks/databricks.yml` packages the current wheel and declares
the task as a Databricks Declarative Automation Bundle.

The default paths use a Unity Catalog Volume and contain no secrets. Upload only artificial test
artifacts to those paths, use an existing least-privilege test cluster, and authenticate the
Databricks CLI with an ephemeral test principal outside the bundle configuration.

```console
cd examples/databricks
databricks bundle validate --var cluster_id=<test-cluster-id>
databricks bundle deploy --var cluster_id=<test-cluster-id>
databricks bundle run privacy_aware_release_gate \
  --var cluster_id=<test-cluster-id> \
  --params passport=/Volumes/privacy_aware/demo/releases/passport.json,asset=/Volumes/privacy_aware/demo/releases/artificial-customers.csv
```

The task implementation is exercised locally against valid and tampered artificial assets. Bundle
deployment and a live Databricks run have not been executed in this repository because no authorized
workspace or credential was available. The bundle follows the official
[Python script task](https://docs.databricks.com/aws/en/dev-tools/bundles/job-task-types#python-script-task)
and [wheel dependency](https://docs.databricks.com/aws/en/dev-tools/bundles/library-dependencies#python-wheel-file)
configuration, but that documentation alignment is not a live platform result.
