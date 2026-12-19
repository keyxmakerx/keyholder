# kh-snapshot: the backup token (spec 4.7). It can take a Raft snapshot and renew itself, nothing
# else. A snapshot is encrypted by the vault's barrier: restoring it needs the unseal keys.
path "sys/storage/raft/snapshot" { capabilities = ["read"] }
path "auth/token/lookup-self"    { capabilities = ["read"] }
path "auth/token/renew-self"     { capabilities = ["update"] }
