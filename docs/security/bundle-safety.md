# Bundle safety

The bundle verifier reads ZIP members in place and never extracts them. Before reading content,
it rejects absolute and parent paths, backslashes, drive-like paths, links, duplicate names,
directories, encryption, too many entries, oversized entries/archives, excess total expansion,
and suspicious compression ratios. It then performs bounded reads and requires exact manifest
membership, size, and SHA-256 matches.

Current defaults are 256 entries, 128 MiB per member, 512 MiB total uncompressed data, 512 MiB
archive size, and a 200:1 compression-ratio ceiling. These are parser safety limits, not privacy
or suitability limits. Applications should use stricter limits where appropriate.
